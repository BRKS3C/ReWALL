//! ¿Existe un archivo o una carpeta? Solo en unidades locales.
//!
//! Las rutas llegan de fuera (condiciones de filtros ajenos, el `appId` de un evento) y pueden
//! ser de red. Consultar una haría que el equipo se conectara a ese servidor y se autenticara
//! con su cuenta (desde el servicio, la del equipo: retransmisión NTLM, `PLANS.md`, "Riesgos").
//! Por eso solo se aceptan rutas `X:\…` de una letra de unidad que **no** sea de red
//! (`GetDriveTypeW`, que mira la letra sin abrir nada); con cualquier otra (UNC `\\servidor\…`,
//! `\\?\…`, `\\.\…`, relativas, unidades de red o que no existen) se responde `ProbeError` sin
//! consultarla.
//!
//! Límite conocido: un enlace simbólico de una unidad local que apunte a una ruta de red se
//! seguiría (Windows evalúa los enlaces local → remoto por defecto). Las rutas que se consultan
//! son de `Program Files` o de filtros de WFP, que solo puede crear un administrador.

use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rewall_model::ProbeError;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GetLastError, HANDLE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAGS_AND_ATTRIBUTES, FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS, GetDriveTypeW,
    GetFileAttributesW, GetFinalPathNameByHandleW, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
    VOLUME_NAME_DOS,
};
use windows::core::PCWSTR;

use crate::{MAX_NT_PATH, short, win32_message};

// Tipos de unidad de `GetDriveTypeW` (`WinBase.h`). Están en `Win32_System_WindowsProgramming`
// del crate `windows`, que no se activa solo por esto.
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

/// Sin `\\?\`, la API de archivos no admite rutas de `MAX_PATH` (260) caracteres o más.
pub(crate) const MAX_PATH: usize = 260;

/// La raíz (`C:\` y un cero) de una ruta `X:\…` o `X:/…`; `None` si no es de una letra de
/// unidad.
fn drive_root(path: &[u16]) -> Option<[u16; 4]> {
    let letter = |c: u16| u8::try_from(c).is_ok_and(|b| b.is_ascii_alphabetic());
    match path {
        [d, colon, sep, ..]
            if letter(*d)
                && *colon == u16::from(b':')
                && (*sep == u16::from(b'\\') || *sep == u16::from(b'/')) =>
        {
            Some([*d, u16::from(b':'), u16::from(b'\\'), 0])
        }
        _ => None,
    }
}

/// Una ruta normal de una unidad local, ya comprobada: `X:\…` de una letra que no es de red,
/// sin ceros dentro y de menos de [`MAX_PATH`] caracteres. Es lo único que este crate abre o
/// pasa a la API de archivos (contrato de `SystemProbe`: nunca se toca la red).
pub(crate) struct LocalPath {
    /// La ruta en UTF-16, terminada en cero.
    wide: Vec<u16>,
}

impl LocalPath {
    /// Comprueba la ruta sin abrir nada (solo `GetDriveTypeW` sobre su letra). `what` es lo que
    /// se quería comprobar, para el mensaje de error (`si existe C:\…`).
    pub(crate) fn new(path: &Path, what: &str) -> Result<Self, ProbeError> {
        let fail = |reason: String| ProbeError {
            what: what.to_owned(),
            reason,
        };
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        let Some(root) = drive_root(&wide) else {
            return Err(fail(
                "no es una ruta de una unidad local (C:\\…); ReWALL no consulta rutas de red"
                    .into(),
            ));
        };
        if wide.contains(&0) {
            return Err(fail("la ruta lleva un carácter nulo".into()));
        }
        if wide.len() >= MAX_PATH {
            return Err(fail("la ruta es demasiado larga".into()));
        }
        // SAFETY: `root` es `X:\` terminado en cero y vive durante la llamada. GetDriveTypeW mira
        // la letra de unidad sin abrir nada en ella.
        match unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } {
            DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK => {}
            DRIVE_REMOTE => {
                return Err(fail(
                    "es una unidad de red; ReWALL no consulta rutas de red".into(),
                ));
            }
            DRIVE_NO_ROOT_DIR => return Err(fail("esa unidad no existe".into())),
            other => return Err(fail(format!("no se sabe qué tipo de unidad es ({other})"))),
        }
        wide.push(0);
        Ok(Self { wide })
    }

    /// La ruta para la API de Windows. Vale mientras viva `self`.
    pub(crate) fn as_pcwstr(&self) -> PCWSTR {
        PCWSTR(self.wide.as_ptr())
    }

    /// Los atributos del archivo o la carpeta; `None` si no existe.
    pub(crate) fn attributes(&self) -> Result<Option<u32>, WIN32_ERROR> {
        // SAFETY: `wide` termina en cero, no lleva otro cero y vive durante la llamada.
        let attributes = unsafe { GetFileAttributesW(self.as_pcwstr()) };
        if attributes != INVALID_FILE_ATTRIBUTES {
            return Ok(Some(attributes));
        }
        // SAFETY: sin parámetros; lee el error de la llamada anterior, del mismo hilo.
        let code = unsafe { GetLastError() };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            Ok(None)
        } else {
            Err(code)
        }
    }

    /// Abre el archivo o la carpeta con el acceso pedido, compartiéndolo del todo (un
    /// ejecutable en marcha está abierto por Windows). Con `FILE_FLAG_BACKUP_SEMANTICS`, para
    /// poder abrir también carpetas, y con los `extra_flags` que se pidan.
    pub(crate) fn open(
        &self,
        access: u32,
        extra_flags: FILE_FLAGS_AND_ATTRIBUTES,
    ) -> Result<OwnedHandle, WIN32_ERROR> {
        // SAFETY: la ruta termina en cero y vive durante la llamada; sin atributos de seguridad
        // ni plantilla. El handle que devuelve pasa a `OwnedHandle`, que lo cierra.
        let handle = unsafe {
            CreateFileW(
                self.as_pcwstr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | extra_flags,
                None,
            )
        };
        match handle {
            Ok(handle) => Ok(OwnedHandle(handle)),
            Err(e) => Err(WIN32_ERROR::from_error(&e).unwrap_or(WIN32_ERROR(0))),
        }
    }
}

/// Un handle de archivo propio, que se cierra con `CloseHandle` al soltarlo.
pub(crate) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: el handle es válido (lo dio CreateFileW) y solo se cierra aquí, una vez.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// ¿Existe este archivo o esta carpeta? Solo rutas de unidades locales.
pub(crate) fn file_exists(path: &Path) -> Result<bool, ProbeError> {
    let what = format!("si existe {}", short(&path.to_string_lossy()));
    let local = LocalPath::new(path, &what)?;
    match local.attributes() {
        Ok(found) => Ok(found.is_some()),
        // Acceso denegado, unidad sin disco…: no se sabe.
        Err(code) => Err(ProbeError {
            what,
            reason: win32_message(code),
        }),
    }
}

/// La misma ruta con sus mayúsculas reales (WFP la da en minúsculas), si es de una unidad local
/// y existe. `None` si no se puede saber: ruta de red, no existe, acceso denegado o una ruta
/// final distinta de la pedida (por un enlace o un nombre corto `PROGRA~1`), porque entonces no
/// serían las mayúsculas de la misma ruta.
///
/// Se abre la ruta solo para leer sus atributos y se pide su nombre normalizado
/// (`GetFinalPathNameByHandleW`). Con `FILE_FLAG_OPEN_REPARSE_POINT` no se sigue un enlace en el
/// último elemento: se queda con el nombre del propio enlace.
pub(crate) fn real_case(path: &Path) -> Option<PathBuf> {
    let local = LocalPath::new(path, "").ok()?;
    let handle = local
        .open(FILE_READ_ATTRIBUTES.0, FILE_FLAG_OPEN_REPARSE_POINT)
        .ok()?;
    let final_path = final_path_name(&handle)?;
    let final_path = strip_verbatim(&final_path)?;
    same_ignoring_case(final_path, &path.to_string_lossy()).then(|| PathBuf::from(final_path))
}

/// El nombre normalizado de un handle (`\\?\C:\…`), con letra de unidad. El búfer crece
/// una vez si no cabe.
fn final_path_name(handle: &OwnedHandle) -> Option<String> {
    let mut buf = vec![0u16; MAX_PATH + 8];
    for _ in 0..2 {
        // SAFETY: el handle es válido mientras viva `handle`; el crate pasa el puntero y la
        // longitud de `buf`, que es nuestro, y Windows escribe como mucho eso.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle.raw(),
                buf.as_mut_slice(),
                // Los dos valen 0; se escriben para que se lea qué se pide.
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
            )
        };
        let n = usize::try_from(n).ok()?;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return String::from_utf16(&buf[..n]).ok();
        }
        // No cabe: `n` es lo que hace falta, con el cero. Hasta el máximo de una ruta de NT.
        if n > MAX_NT_PATH + 1 {
            return None;
        }
        buf.resize(n, 0);
    }
    None
}

/// `C:\…` de un `\\?\C:\…`; `None` si no es una ruta con letra de unidad (por ejemplo
/// `\\?\UNC\…`).
fn strip_verbatim(path: &str) -> Option<&str> {
    let rest = path.strip_prefix(r"\\?\")?;
    let wide: Vec<u16> = rest.encode_utf16().take(3).collect();
    drive_root(&wide).map(|_| rest)
}

/// ¿Son el mismo texto sin distinguir mayúsculas (también las que no son ASCII, como `Ñ`)? Las
/// barras `/` cuentan como `\`.
fn same_ignoring_case(a: &str, b: &str) -> bool {
    let fold = |s: &str| -> Vec<char> {
        s.chars()
            .map(|c| if c == '/' { '\\' } else { c })
            .flat_map(char::to_lowercase)
            .collect()
    };
    fold(a) == fold(b)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn root(text: &str) -> Option<String> {
        let wide: Vec<u16> = text.encode_utf16().collect();
        drive_root(&wide).map(|r| String::from_utf16_lossy(&r[..3]))
    }

    #[test]
    fn solo_las_rutas_con_letra_de_unidad_tienen_raiz() {
        assert_eq!(root(r"C:\Windows").as_deref(), Some(r"C:\"));
        assert_eq!(root("d:/x").as_deref(), Some(r"d:\"));
        for path in [
            r"\\servidor\recurso\x.exe",
            r"\\?\C:\Windows",
            r"\\?\UNC\servidor\recurso",
            r"\\.\pipe\x",
            "//servidor/recurso",
            r"\device\mup\servidor\x.exe",
            r"Windows\x.exe",
            "C:",
            "C:x.exe",
            "",
            r"Ñ:\x",
            r"1:\x",
        ] {
            assert_eq!(root(path), None, "{path}");
        }
    }

    #[test]
    fn las_rutas_que_no_son_locales_dan_error_sin_consultarlas() {
        for path in [
            r"\\servidor\recurso\x.exe",
            r"\\?\UNC\servidor\recurso\x.exe",
            "//servidor/recurso/x.exe",
            r"relativa\x.exe",
        ] {
            let err = file_exists(Path::new(path)).unwrap_err();
            assert!(err.reason.contains("rutas de red"), "{path}: {err}");
        }
        let err = file_exists(Path::new("C:\\a\0b")).unwrap_err();
        assert!(err.reason.contains("nulo"), "{err}");
        let long = format!(r"C:\{}", "x".repeat(MAX_PATH));
        let err = file_exists(Path::new(&long)).unwrap_err();
        assert!(err.reason.contains("larga"), "{err}");
    }

    /// Una carpeta temporal propia con un archivo de nombre en mayúsculas y minúsculas; se borra
    /// al soltarla.
    pub(crate) struct TempTree {
        pub(crate) root: PathBuf,
        pub(crate) file: PathBuf,
    }

    impl TempTree {
        pub(crate) fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "ReWALL-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let dir = root.join("Carpeta Ñandú");
            std::fs::create_dir_all(&dir).expect("se crea la carpeta temporal");
            let file = dir.join("Programa.EXE");
            std::fs::write(&file, b"MZ").expect("se crea el archivo");
            Self { root, file }
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn las_mayusculas_reales_de_un_archivo_que_existe() {
        let tree = TempTree::new("mayusculas");
        let expected = real_case(&tree.file).expect("el archivo existe");
        // Con la ruta en minúsculas (como la da WFP), sale la misma ruta con sus mayúsculas.
        let lower = PathBuf::from(tree.file.to_string_lossy().to_lowercase());
        assert_eq!(real_case(&lower), Some(expected.clone()));
        assert!(
            expected
                .to_string_lossy()
                .ends_with(r"\Carpeta Ñandú\Programa.EXE"),
            "{}",
            expected.display()
        );
        // También con `/` y una carpeta.
        let slashes = PathBuf::from(lower.to_string_lossy().replace('\\', "/"));
        assert_eq!(real_case(&slashes), Some(expected.clone()));
        let dir = PathBuf::from(tree.file.parent().unwrap().to_string_lossy().to_uppercase());
        assert_eq!(real_case(&dir).as_deref(), expected.parent());
    }

    #[test]
    fn sin_mayusculas_reales_si_no_existe_o_no_es_local() {
        let tree = TempTree::new("sin-mayusculas");
        assert_eq!(real_case(&tree.file.with_file_name("no-existe.exe")), None);
        for path in [
            r"\\192.0.2.1\recurso\x.exe",
            r"\\?\C:\Windows",
            r"relativa\x.exe",
        ] {
            assert_eq!(real_case(Path::new(path)), None, "{path}");
        }
    }

    #[test]
    fn la_ruta_final_se_compara_sin_mayusculas_ni_prefijo() {
        assert_eq!(strip_verbatim(r"\\?\C:\Windows"), Some(r"C:\Windows"));
        assert_eq!(strip_verbatim(r"\\?\UNC\servidor\x"), None);
        assert_eq!(strip_verbatim(r"C:\Windows"), None);
        assert!(same_ignoring_case(r"C:\Ñandú\X.exe", "c:/ñandú/x.EXE"));
        assert!(!same_ignoring_case(
            r"C:\Users\a",
            r"C:\Documents and Settings\a"
        ));
        assert!(!same_ignoring_case(r"C:\PROGRA~1", r"C:\Program Files"));
    }
}
