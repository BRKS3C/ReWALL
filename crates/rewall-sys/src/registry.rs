//! Lectura del registro: "Programas instalados", las carpetas de programas y "App Paths" (dónde
//! está el programa que abre `Win+R` con un nombre como `chrome.exe`).
//!
//! Solo lee, con `KEY_READ` y `KEY_QUERY_VALUE`, que los usuarios tienen en esas claves: no
//! necesita administrador. El registro lo escribe cualquier instalador, así que se lee con
//! límites: como mucho [`MAX_SUBKEYS`] entradas por vista, valores de como mucho
//! [`MAX_VALUE_BYTES`] y textos recortados a [`MAX_TEXT_CHARS`] caracteres.
//!
//! `HKEY_CURRENT_USER` es el del usuario que ejecuta ReWALL. Desde el servicio (LocalSystem,
//! fase 2) sería el de la cuenta del sistema, no el del usuario de la sesión.

use std::path::PathBuf;

use rewall_model::{
    KnownFolder, ProbeError, ProbeReason, ProbeSubject, RegistryView, UninstallEntry,
};
use windows::Wdk::System::Registry::NtDeleteKey;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    ERROR_UNSUPPORTED_TYPE, HANDLE, RtlNtStatusToDosError, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, REG_OPTION_OPEN_LINK, REG_SAM_FLAGS, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ,
    RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::{wide, win32_error};

/// Como mucho se leen estas entradas de cada vista de "Programas instalados".
pub(crate) const MAX_SUBKEYS: usize = 4096;

/// Un valor de texto de más de 64 KiB no es un nombre ni una ruta: se ignora.
const MAX_VALUE_BYTES: u32 = 64 * 1024;

/// Los textos se recortan a estos caracteres.
pub(crate) const MAX_TEXT_CHARS: usize = 1024;

/// Un nombre de clave tiene como mucho 255 caracteres.
const MAX_KEY_NAME: usize = 255;

const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";
const WINDOWS_NT_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const PROFILE_LIST_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const APP_PATHS_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";

/// Una clave abierta, cerrada al soltarla.
pub(crate) struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: la clave la abrió RegOpenKeyExW, sigue abierta y solo se cierra aquí, una
        // vez. Las claves predefinidas (`HKEY_LOCAL_MACHINE`…) nunca se envuelven.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

impl RegKey {
    /// La clave, para abrir una de dentro. Vale mientras viva `self`.
    pub(crate) fn raw(&self) -> HKEY {
        self.0
    }

    /// Abre `path` bajo `parent`. `Ok(None)` si no existe.
    pub(crate) fn open(
        parent: HKEY,
        path: &str,
        access: REG_SAM_FLAGS,
    ) -> Result<Option<Self>, WIN32_ERROR> {
        Self::open_with(parent, path, None, access)
    }

    fn open_with(
        parent: HKEY,
        path: &str,
        options: Option<u32>,
        access: REG_SAM_FLAGS,
    ) -> Result<Option<Self>, WIN32_ERROR> {
        let path = wide(path).ok_or(ERROR_FILE_NOT_FOUND)?;
        let mut key = HKEY::default();
        // SAFETY: `parent` es una clave predefinida o una abierta que vive más que esta
        // llamada, `path` termina en cero y `key` vive durante la llamada.
        let status =
            unsafe { RegOpenKeyExW(parent, PCWSTR(path.as_ptr()), options, access, &mut key) };
        match status {
            ERROR_SUCCESS => Ok(Some(Self(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            other => Err(other),
        }
    }

    /// Como [`Self::open`], pero si la última clave de `path` es un enlace del registro, abre el enlace y
    /// no aquello a lo que apunta. Para lo que escribe otro usuario.
    pub(crate) fn open_without_following(
        parent: HKEY,
        path: &str,
        access: REG_SAM_FLAGS,
    ) -> Result<Option<Self>, WIN32_ERROR> {
        Self::open_with(parent, path, Some(REG_OPTION_OPEN_LINK.0), access)
    }

    /// Borra **esta** clave, la del handle y no otra que ahora tenga su nombre; si es un enlace
    /// del registro, el enlace y no su destino. Falla si tiene subclaves.
    ///
    /// Con `NtDeleteKey`: `RegDeleteKeyW` con un nombre vacío sigue el enlace y borra aquello a
    /// lo que apunta (`F-629ec65f87`).
    pub(crate) fn delete(&self) -> Result<(), WIN32_ERROR> {
        // SAFETY: un `HKEY` de una clave abierta (no una predefinida, ver `Drop`) es el handle de
        // la clave en el núcleo; vive mientras viva `self` y está abierto con `DELETE`.
        let status = unsafe { NtDeleteKey(HANDLE(self.0.0)) };
        if status.is_ok() {
            return Ok(());
        }
        // SAFETY: sin punteros; convierte un número en otro.
        Err(WIN32_ERROR(unsafe { RtlNtStatusToDosError(status) }))
    }

    /// Nombres de sus subclaves, como mucho `max`.
    pub(crate) fn subkeys(&self, max: usize) -> Result<Vec<String>, WIN32_ERROR> {
        let mut names = Vec::new();
        let mut buf = [0u16; MAX_KEY_NAME + 1];
        let mut index = 0u32;
        while names.len() < max {
            let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: la clave está abierta; `buf` tiene `len` caracteres y vive durante la
            // llamada, igual que `len`. Los demás parámetros opcionales van nulos.
            let status = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            index = index.saturating_add(1);
            match status {
                ERROR_SUCCESS => {
                    let len = usize::try_from(len).unwrap_or(0).min(buf.len());
                    names.push(String::from_utf16_lossy(&buf[..len]));
                }
                // Un nombre más largo de lo que permite el registro: se salta.
                ERROR_MORE_DATA => {}
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(other),
            }
            if index == u32::MAX {
                break;
            }
        }
        Ok(names)
    }

    /// Un valor de texto (`REG_SZ` o `REG_EXPAND_SZ`, sin expandir), recortado a
    /// [`MAX_TEXT_CHARS`]. `Ok(None)` si no existe, es de otro tipo o es demasiado grande.
    pub(crate) fn string(&self, value: &str) -> Result<Option<String>, WIN32_ERROR> {
        let Some(value) = wide(value) else {
            return Ok(None);
        };
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut size = 0u32;
        // SAFETY: la clave está abierta, `value` termina en cero y `size` vive durante la
        // llamada; sin buffer, solo pide el tamaño.
        let status = unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                PCWSTR(value.as_ptr()),
                flags,
                None,
                None,
                Some(&mut size),
            )
        };
        match status {
            ERROR_SUCCESS => {}
            // No existe o es de otro tipo (`ERROR_UNSUPPORTED_TYPE`): no hay texto.
            ERROR_FILE_NOT_FOUND | ERROR_UNSUPPORTED_TYPE => return Ok(None),
            other => return Err(other),
        }
        if size == 0 || size > MAX_VALUE_BYTES {
            return Ok(None);
        }
        let mut buf = vec![0u16; usize::try_from(size).unwrap_or(0).div_ceil(2)];
        let mut size = u32::try_from(buf.len() * 2).unwrap_or(0);
        // SAFETY: igual que antes, con `buf`, de `size` bytes, que vive durante la llamada.
        let status = unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                PCWSTR(value.as_ptr()),
                flags,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        match status {
            ERROR_SUCCESS => {}
            // Cambió entre las dos llamadas o ya no es un texto: se ignora.
            ERROR_FILE_NOT_FOUND | ERROR_MORE_DATA | ERROR_UNSUPPORTED_TYPE => return Ok(None),
            other => return Err(other),
        }
        let chars = (usize::try_from(size).unwrap_or(0) / 2).min(buf.len());
        let text = &buf[..chars];
        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        let text = String::from_utf16_lossy(&text[..end]);
        Ok(Some(text.chars().take(MAX_TEXT_CHARS).collect()))
    }

    /// Un valor de texto, o `None` si no se puede leer por lo que sea.
    fn string_or_none(&self, value: &str) -> Option<String> {
        self.string(value)
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
    }
}

/// Programas instalados, de la máquina (64 y 32 bits) y del usuario.
pub(crate) fn uninstall_entries() -> Result<Vec<UninstallEntry>, ProbeError> {
    let views = [
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, RegistryView::Machine64),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, RegistryView::Machine32),
        (
            HKEY_CURRENT_USER,
            REG_SAM_FLAGS::default(),
            RegistryView::User,
        ),
    ];
    let fail = |view: RegistryView, code: WIN32_ERROR| ProbeError {
        what: ProbeSubject::InstalledPrograms,
        reason: ProbeReason::Registry {
            view,
            error: win32_error(code),
        },
    };
    let mut entries = Vec::new();
    for (root, view, label) in views {
        let Some(list) =
            RegKey::open(root, UNINSTALL_KEY, KEY_READ | view).map_err(|code| fail(label, code))?
        else {
            continue;
        };
        for key_name in list
            .subkeys(MAX_SUBKEYS)
            .map_err(|code| fail(label, code))?
        {
            // Una entrada que no se puede abrir (permisos, se borró ahora) se salta.
            let Ok(Some(entry)) = RegKey::open(list.0, &key_name, KEY_QUERY_VALUE | view) else {
                continue;
            };
            // Sin `DisplayName` no sale en "Programas y características".
            let Some(display_name) = entry.string_or_none("DisplayName") else {
                continue;
            };
            entries.push(UninstallEntry {
                key_name,
                display_name,
                publisher: entry.string_or_none("Publisher"),
                display_version: entry.string_or_none("DisplayVersion"),
                install_location: entry.string_or_none("InstallLocation"),
                uninstall_string: entry.string_or_none("UninstallString"),
            });
        }
    }
    Ok(entries)
}

/// La carpeta de programas, de `HKLM\…\CurrentVersion` (`ProgramFilesDir`), que es de donde
/// sale la variable `%ProgramFiles%`. Se lee la vista de 64 bits: en la de 32, Windows
/// devuelve la de x86 también como `ProgramFilesDir`.
pub(crate) fn program_files(folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
    let value = match folder {
        KnownFolder::ProgramFiles => "ProgramFilesDir",
        KnownFolder::ProgramFilesX86 => "ProgramFilesDir (x86)",
    };
    let fail = |code: WIN32_ERROR| ProbeError {
        what: ProbeSubject::Folder { folder },
        reason: ProbeReason::Windows(win32_error(code)),
    };
    let Some(key) = RegKey::open(
        HKEY_LOCAL_MACHINE,
        CURRENT_VERSION_KEY,
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
    )
    .map_err(fail)?
    else {
        return Ok(None);
    };
    Ok(key
        .string(value)
        .map_err(fail)?
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from))
}

/// `%ProgramData%` (`C:\ProgramData`), del registro de la máquina. Windows la guarda como
/// `%SystemDrive%\ProgramData`: la unidad se saca de `SystemRoot`, también del registro, y no de la variable
/// de entorno, que la puede cambiar el usuario. Con cualquier otra variable, `None`.
pub(crate) fn program_data() -> Result<Option<PathBuf>, WIN32_ERROR> {
    let read = |path: &str, value: &str| {
        RegKey::open(HKEY_LOCAL_MACHINE, path, KEY_QUERY_VALUE | KEY_WOW64_64KEY)?
            .map_or(Ok(None), |key| key.string(value))
    };
    let folder = read(PROFILE_LIST_KEY, "ProgramData")?;
    let root = read(WINDOWS_NT_KEY, "SystemRoot")?;
    Ok(folder.and_then(|folder| on_system_drive(&folder, root.as_deref())))
}

/// `folder` con la unidad de `root` en lugar de `%SystemDrive%`.
fn on_system_drive(folder: &str, root: Option<&str>) -> Option<PathBuf> {
    const VARIABLE: &str = "%SystemDrive%";
    let path = match folder.split_at_checked(VARIABLE.len()) {
        Some((start, rest)) if start.eq_ignore_ascii_case(VARIABLE) => {
            format!("{}{rest}", root?.get(..2)?)
        }
        _ => folder.to_owned(),
    };
    (!path.is_empty() && !path.contains('%')).then(|| PathBuf::from(path))
}

/// La carpeta de perfil de la cuenta `sid`, según `ProfileList` (`HKLM`).
pub(crate) fn profile_of(sid: &str) -> Result<Option<PathBuf>, WIN32_ERROR> {
    let access = KEY_READ | KEY_WOW64_64KEY;
    let root = RegKey::open(HKEY_LOCAL_MACHINE, WINDOWS_NT_KEY, access)?
        .map_or(Ok(None), |key| key.string("SystemRoot"))?;
    let folder = RegKey::open(HKEY_LOCAL_MACHINE, PROFILE_LIST_KEY, access)?
        .map_or(Ok(None), |list| RegKey::open(list.raw(), sid, access))?
        .and_then(|profile| profile.string_or_none("ProfileImagePath"));
    Ok(folder.and_then(|folder| on_system_drive(&folder, root.as_deref())))
}

/// Las carpetas de perfil de los usuarios del PC (no las de las cuentas de servicio), según `ProfileList`.
/// Solo `HKLM`, que escriben los administradores.
pub(crate) fn user_profiles(max: usize) -> Result<Vec<PathBuf>, WIN32_ERROR> {
    let access = KEY_READ | KEY_WOW64_64KEY;
    let root = RegKey::open(HKEY_LOCAL_MACHINE, WINDOWS_NT_KEY, access)?
        .map_or(Ok(None), |key| key.string("SystemRoot"))?;
    let Some(list) = RegKey::open(HKEY_LOCAL_MACHINE, PROFILE_LIST_KEY, access)? else {
        return Ok(Vec::new());
    };
    let mut profiles = Vec::new();
    for sid in list.subkeys(max)? {
        // Cuentas de una persona: locales y de dominio (`S-1-5-21-…`) y de Entra ID (`S-1-12-1-…`).
        if !(sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) {
            continue;
        }
        let Ok(Some(profile)) = RegKey::open(list.raw(), &sid, access) else {
            continue;
        };
        let folder = profile.string_or_none("ProfileImagePath");
        profiles.extend(folder.and_then(|folder| on_system_drive(&folder, root.as_deref())));
    }
    Ok(profiles)
}

/// Las rutas que registra "App Paths" para un ejecutable (`chrome.exe`): el valor por defecto de
/// `App Paths\<ejecutable>`, del usuario y de la máquina (64 y 32 bits), sin repetir, con las
/// comillas quitadas y las variables (`%ProgramFiles%`) expandidas. Vacío si el nombre no es un
/// nombre de archivo simple (con `\` o `/` se leería otra clave) o si no hay nada.
pub(crate) fn app_paths(exe_name: &str) -> Vec<PathBuf> {
    if !is_plain_file_name(exe_name) {
        return Vec::new();
    }
    let path = format!(r"{APP_PATHS_KEY}\{exe_name}");
    let views = [
        (HKEY_CURRENT_USER, REG_SAM_FLAGS::default()),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
    ];
    let mut found: Vec<PathBuf> = Vec::new();
    for (root, view) in views {
        let Ok(Some(key)) = RegKey::open(root, &path, KEY_QUERY_VALUE | view) else {
            continue;
        };
        let Some(value) = key.string_or_none("") else {
            continue;
        };
        let value = expand_env(value.trim().trim_matches('"'));
        if value.is_empty() {
            continue;
        }
        add_path(&mut found, PathBuf::from(value));
    }
    found
}

/// Añade `candidate` si no está ya. Solo se igualan las mayúsculas ASCII: el plegado de Unicode
/// junta nombres que NTFS distingue (el signo Kelvin y la `k`, `F-bffb48fb80`). Si quedan dos
/// escrituras del mismo archivo, `rewall why` las junta por su ruta NT.
fn add_path(found: &mut Vec<PathBuf>, candidate: PathBuf) {
    let name = candidate.as_os_str();
    if !found
        .iter()
        .any(|p| p.as_os_str().eq_ignore_ascii_case(name))
    {
        found.push(candidate);
    }
}

/// `true` si es un nombre de archivo sin carpetas: ni `\`, ni `/`, ni `..`, ni ceros, y de como
/// mucho [`MAX_KEY_NAME`] caracteres.
fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_KEY_NAME
        && name != "."
        && name != ".."
        && !name.contains(['\\', '/', '\0'])
}

/// Expande las variables `%NOMBRE%` con las del proceso. Una variable que no existe, o un `%`
/// suelto, se deja como está (igual que hace Windows).
fn expand_env(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('%') {
            Some(end) if end > 0 => {
                let name = &after[..end];
                match std::env::var(name) {
                    Ok(value) => out.push_str(&value),
                    Err(_) => {
                        out.push('%');
                        out.push_str(name);
                        out.push('%');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn solo_nombres_de_archivo_simples() {
        assert!(is_plain_file_name("chrome.exe"));
        assert!(is_plain_file_name("Mi programa.exe"));
        for bad in ["", ".", "..", r"..\Run", "a/b.exe", r"x\y.exe", "a\0b.exe"] {
            assert!(!is_plain_file_name(bad), "{bad:?}");
        }
        assert!(!is_plain_file_name(&"x".repeat(MAX_KEY_NAME + 1)));
        assert!(app_paths(r"..\..\Run").is_empty());
    }

    /// Hallazgo `F-bffb48fb80`: el usuario registra en "App Paths" la ruta de la máquina con una
    /// letra que Unicode iguala pero NTFS no (el signo Kelvin por una `k`). Son dos archivos: la
    /// ruta de la máquina no se pierde.
    #[test]
    fn dos_rutas_que_ntfs_distingue_no_se_dan_por_repetidas() {
        for (user, machine) in [
            ("C:\\Apps\\\u{212A}it\\a.exe", r"C:\Apps\Kit\a.exe"),
            ("C:\\Apps\\\u{212B}\\a.exe", "C:\\Apps\\\u{E5}\\a.exe"),
            ("C:\\Apps\\\u{2126}\\a.exe", "C:\\Apps\\\u{3C9}\\a.exe"),
        ] {
            let mut found = Vec::new();
            add_path(&mut found, PathBuf::from(user));
            add_path(&mut found, PathBuf::from(machine));
            assert_eq!(found, [PathBuf::from(user), PathBuf::from(machine)]);
        }
        // Con otras mayúsculas ASCII sí es la misma.
        let mut found = Vec::new();
        add_path(&mut found, PathBuf::from(r"C:\Apps\Kit\a.exe"));
        add_path(&mut found, PathBuf::from(r"c:\apps\KIT\A.EXE"));
        assert_eq!(found, [PathBuf::from(r"C:\Apps\Kit\a.exe")]);
    }

    #[test]
    fn expande_variables_y_deja_las_que_no_existen() {
        let root = std::env::var("SystemRoot").expect("SystemRoot existe");
        assert_eq!(
            expand_env(r"%SystemRoot%\System32\curl.exe"),
            format!(r"{root}\System32\curl.exe")
        );
        assert_eq!(
            expand_env("%REWALL_NO_EXISTE_ESTA_VARIABLE%\\x"),
            "%REWALL_NO_EXISTE_ESTA_VARIABLE%\\x"
        );
        assert_eq!(expand_env("100% seguro"), "100% seguro");
        assert_eq!(expand_env("%%"), "%%");
        assert_eq!(expand_env("sin variables"), "sin variables");
    }

    /// Borra la clave de prueba de `HKCU` al soltarla, aunque el test falle.
    struct TestKey(String);

    impl Drop for TestKey {
        fn drop(&mut self) {
            let _ = Command::new("reg").args(["delete", &self.0, "/f"]).output();
        }
    }

    #[test]
    fn lee_app_paths_del_usuario_con_comillas_y_variables() {
        let exe = format!("rewall-prueba-{}.exe", std::process::id());
        let key = TestKey(format!(r"HKCU\{APP_PATHS_KEY}\{exe}"));
        let added = Command::new("reg")
            .args([
                "add",
                &key.0,
                "/ve",
                "/t",
                "REG_EXPAND_SZ",
                "/d",
                r#""%SystemRoot%\System32\curl.exe""#,
                "/f",
            ])
            .output()
            .expect("se ejecuta reg.exe");
        assert!(added.status.success(), "{added:?}");
        let root = std::env::var("SystemRoot").expect("SystemRoot existe");
        assert_eq!(
            app_paths(&exe),
            vec![PathBuf::from(format!(r"{root}\System32\curl.exe"))]
        );
        assert!(app_paths("rewall-no-existe-este-programa.exe").is_empty());
    }

    #[test]
    fn la_unidad_de_programdata_no_sale_del_entorno() {
        let at = |folder, root| on_system_drive(folder, root);
        let windows = Some(r"D:\WINDOWS");
        let expected = Some(PathBuf::from(r"D:\ProgramData"));
        assert_eq!(at(r"%SystemDrive%\ProgramData", windows), expected);
        assert_eq!(at(r"%systemdrive%\ProgramData", windows), expected);
        assert_eq!(at(r"D:\ProgramData", None), expected);
        for (folder, root) in [
            (r"%SystemDrive%\ProgramData", None),
            (r"%SystemDrive%\ProgramData", Some("D")),
            (r"%PUBLIC%\ProgramData", windows),
            ("", windows),
        ] {
            assert_eq!(at(folder, root), None, "{folder}");
        }
    }
}
