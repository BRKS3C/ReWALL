//! Apoyo a los tests. Lanzar un programa sin administrador, en [`unelevated`]. Y, para los de archivos, un
//! *oplock* sobre un archivo, como el que pondría su dueño para
//! colgar a quien lo abra (hallazgos `F-97d430c466` y `X-ed8fda0091` de la auditoría de la
//! fase 1). Solo existe en los tests de este crate y con la feature `test-support`: nunca entra en
//! ReWALL.
//!
//! El oplock es de lectura, escritura y handle (RWH, `FSCTL_REQUEST_OPLOCK`). Quien abra el
//! archivo para leer su contenido lo rompe y, si no pasa `FILE_COMPLETE_IF_OPLOCKED`, espera a que
//! el dueño confirme la ruptura. Aquí nunca se confirma: el oplock se suelta al soltar el
//! [`Oplock`], que cierra su handle.

pub mod unelevated;

use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use rewall_model::{ProbeReason, ProbeSubject};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_CREATE_SYMBOLIC_LINK_NAME, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_OVERLAPPED,
    FILE_GENERIC_READ, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, OPEN_EXISTING,
};
use windows::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, FSCTL_SET_REPARSE_POINT, OPLOCK_LEVEL_CACHE_HANDLE,
    OPLOCK_LEVEL_CACHE_READ, OPLOCK_LEVEL_CACHE_WRITE, REQUEST_OPLOCK_CURRENT_VERSION,
    REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
};
use windows::core::PCWSTR;

use crate::files::{LocalPath, OpenError, SHARE_ALL, Want, check_attributes, open_child};

/// A dónde lleva el punto de reanálisis que pone [`open_after_linking`].
#[derive(Debug, Clone, Copy)]
pub enum Link<'a> {
    /// Un punto de montaje (*junction*) a una carpeta local: no pide privilegios.
    Junction(&'a Path),
    /// Un enlace simbólico a una ruta del núcleo (`\??\C:\…`, `\??\UNC\servidor\recurso`): pide
    /// administrador o el Modo de desarrollador.
    Symlink(&'a str),
}

/// Abre `folder` como lo hace `open_no_follow`, comprobando que no es un enlace, **después** la
/// convierte en uno (tiene que estar vacía) y entonces abre `name` relativo al handle ya
/// comprobado. Es la carrera del hallazgo `F-cb38444509`, sin depender del reloj. Devuelve por qué
/// no se abrió, si no se abrió.
#[allow(clippy::expect_used, reason = "solo lo usan los tests")]
pub fn open_after_linking(folder: &Path, name: &str, link: Link<'_>) -> Result<(), ProbeReason> {
    let local = LocalPath::new(folder, &ProbeSubject::AnyExists).expect("ruta local");
    let checked = local
        .open_no_follow(FILE_READ_ATTRIBUTES, Want::Any)
        .expect("se abre la carpeta, que aún no es un enlace");
    check_attributes(checked.file()).expect("aún no es un enlace");
    link_in_place(folder, link);
    let name: Vec<u16> = name.encode_utf16().collect();
    open_child(checked.file(), &name, FILE_READ_ATTRIBUTES, SHARE_ALL)
        .map(|_| ())
        .map_err(OpenError::reason)
}

/// Pone el punto de reanálisis sobre una carpeta vacía que ya existe: basta con escribir sus
/// atributos, así que tenerla abierta no lo impide.
#[allow(clippy::expect_used, reason = "solo lo usan los tests")]
pub fn link_in_place(folder: &Path, link: Link<'_>) {
    if matches!(link, Link::Symlink(_)) {
        // Un administrador lo tiene, apagado. Si no lo tiene, falla al poner el enlace.
        enable_symlink_privilege();
    }
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(folder)
        .expect("se abre para escribir sus atributos");
    let target: Vec<u16> = match link {
        Link::Junction(path) => format!(r"\??\{}", path.display()),
        Link::Symlink(substitute) => substitute.to_owned(),
    }
    .encode_utf16()
    .collect();
    let bytes = u16::try_from(target.len() * 2).expect("cabe");
    // REPARSE_DATA_BUFFER. El de un punto de montaje lleva el destino, un nombre visible vacío y
    // sus ceros; el de un enlace simbólico, los indicadores (0: ruta absoluta), el destino y el
    // nombre visible, que NTFS no admite vacío.
    let (tag, words): (u32, Vec<u16>) = match link {
        Link::Junction(_) => (
            0xA000_0003,
            [0, bytes, bytes + 2, 0]
                .into_iter()
                .chain(target.iter().copied())
                .chain([0, 0])
                .collect(),
        ),
        Link::Symlink(_) => (
            0xA000_000C,
            [0, bytes, bytes, bytes, 0, 0]
                .into_iter()
                .chain(target.iter().copied())
                .chain(target.iter().copied())
                .collect(),
        ),
    };
    let length = u16::try_from(words.len() * 2).expect("cabe");
    let mut data = tag.to_le_bytes().to_vec();
    data.extend(
        [length, 0]
            .iter()
            .chain(&words)
            .flat_map(|w| w.to_le_bytes()),
    );
    let size = u32::try_from(data.len()).expect("cabe");
    let mut returned = 0;
    // SAFETY: el handle vive con `file`; `data` es nuestro y se pasa su tamaño; no hay salida.
    unsafe {
        DeviceIoControl(
            HANDLE(file.as_raw_handle()),
            FSCTL_SET_REPARSE_POINT,
            Some(data.as_ptr().cast()),
            size,
            None,
            0,
            Some(&mut returned),
            None,
        )
    }
    .expect("se pone el punto de reanálisis");
}

/// Enciende `SeCreateSymbolicLinkPrivilege` en este proceso, si su token lo tiene.
#[allow(clippy::expect_used, reason = "solo lo usan los tests")]
fn enable_symlink_privilege() {
    let mut token = HANDLE::default();
    // SAFETY: el pseudo-handle de este proceso y una salida válida.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) }
        .expect("se abre el token");
    // SAFETY: lo acaba de abrir `OpenProcessToken` y nadie más lo cierra.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Attributes: SE_PRIVILEGE_ENABLED,
            ..Default::default()
        }],
    };
    // SAFETY: un nombre fijo y una salida válida; `privileges` y el token viven durante la llamada.
    unsafe {
        LookupPrivilegeValueW(
            None,
            SE_CREATE_SYMBOLIC_LINK_NAME,
            &mut privileges.Privileges[0].Luid,
        )
        .expect("existe el privilegio");
        AdjustTokenPrivileges(
            HANDLE(token.as_raw_handle()),
            false,
            Some(&raw const privileges),
            0,
            None,
            None,
        )
        .expect("se ajustan los privilegios");
    }
}

/// Lo más que puede tardar una consulta con el oplock puesto. Sin esperar al dueño, abrir y
/// leer un archivo pequeño (y verificar su firma) tarda mucho menos.
pub const QUERY_LIMIT: Duration = Duration::from_secs(10);

/// Lo más que se espera, al soltar el oplock, a que Windows termine la petición. Si no termina,
/// su memoria no se libera (ver [`Oplock::drop`]).
const RELEASE_WAIT_MS: u32 = 5_000;

/// Un oplock RWH sobre un archivo, con su propio handle. Se suelta al soltarlo.
///
/// No es `Send` (lleva `HANDLE`): se crea y se suelta en el mismo hilo, el que pidió la
/// operación, que es donde Windows escribe su resultado.
pub struct Oplock {
    file: HANDLE,
    event: HANDLE,
    /// Lo que Windows escribe cuando termina la petición (al romperse o al soltar el oplock):
    /// tiene que vivir, en la misma dirección, hasta entonces. Sale de `Box::into_raw` y solo se
    /// libera en [`Oplock::drop`], cuando Windows ya terminó; mientras tanto Rust no lo toca.
    request: *mut Request,
}

struct Request {
    overlapped: OVERLAPPED,
    input: REQUEST_OPLOCK_INPUT_BUFFER,
    output: REQUEST_OPLOCK_OUTPUT_BUFFER,
}

impl Oplock {
    /// Abre el archivo (lectura, compartido del todo) y pide un oplock RWH sobre él. Falla si
    /// Windows no lo concede, por ejemplo porque otro programa ya tiene el archivo abierto.
    pub fn read_write_handle(path: &Path) -> Result<Self, String> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` es la ruta terminada en cero y vive durante la llamada; sin atributos
        // de seguridad ni plantilla. El handle pasa enseguida a `Oplock` o se cierra abajo.
        let file = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        }
        .map_err(|e| format!("no se abre el archivo para el oplock: {e}"))?;
        // SAFETY: sin atributos de seguridad ni nombre; evento manual que empieza sin señalar.
        let event = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
            Ok(event) => event,
            Err(e) => {
                // SAFETY: `file` es nuestro y no se usa más.
                let _ = unsafe { CloseHandle(file) };
                return Err(format!("no se crea el evento del oplock: {e}"));
            }
        };
        let version = u16::try_from(REQUEST_OPLOCK_CURRENT_VERSION).unwrap_or(1);
        let size_of = |n: usize| u16::try_from(n).unwrap_or(u16::MAX);
        let request = Box::into_raw(Box::new(Request {
            overlapped: OVERLAPPED {
                hEvent: event,
                ..OVERLAPPED::default()
            },
            input: REQUEST_OPLOCK_INPUT_BUFFER {
                StructureVersion: version,
                StructureLength: size_of(std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>()),
                RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ
                    | OPLOCK_LEVEL_CACHE_WRITE
                    | OPLOCK_LEVEL_CACHE_HANDLE,
                Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
            },
            output: REQUEST_OPLOCK_OUTPUT_BUFFER {
                StructureVersion: version,
                StructureLength: size_of(std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>()),
                ..REQUEST_OPLOCK_OUTPUT_BUFFER::default()
            },
        }));
        // SAFETY: `file` está abierto para E/S asíncrona y `request` (la entrada, la salida y el
        // OVERLAPPED con su evento) es memoria nuestra que no se mueve ni se libera hasta que
        // termina la petición (`Drop`), también si falla. Se pasan los tamaños reales de las
        // estructuras.
        let result = unsafe {
            DeviceIoControl(
                file,
                FSCTL_REQUEST_OPLOCK,
                Some(std::ptr::addr_of!((*request).input).cast()),
                u32::try_from(std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>()).unwrap_or(0),
                Some(std::ptr::addr_of_mut!((*request).output).cast()),
                u32::try_from(std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>()).unwrap_or(0),
                None,
                Some(std::ptr::addr_of_mut!((*request).overlapped)),
            )
        };
        let error = match result {
            // Concedido: la petición queda pendiente hasta que alguien rompa el oplock.
            Err(e) if WIN32_ERROR::from_error(&e) == Some(ERROR_IO_PENDING) => {
                return Ok(Self {
                    file,
                    event,
                    request,
                });
            }
            Err(e) => format!("Windows no concede el oplock: {e}"),
            Ok(()) => "la petición del oplock terminó enseguida: no se concedió".into(),
        };
        // SAFETY: la petición falló o terminó sin quedar pendiente, así que Windows ya no usa
        // `request` (salió de `Box::into_raw`); los dos handles son nuestros. Todo se libera una
        // sola vez.
        unsafe {
            let _ = CloseHandle(file);
            let _ = CloseHandle(event);
            drop(Box::from_raw(request));
        }
        Err(error)
    }

    /// `true` si alguien ya rompió el oplock (abrió el archivo para leer su contenido): Windows
    /// terminó la petición para avisar.
    pub fn broken(&self) -> bool {
        // SAFETY: el evento es nuestro y vive mientras viva `self`.
        unsafe { WaitForSingleObject(self.event, 0) == WAIT_OBJECT_0 }
    }
}

impl Drop for Oplock {
    fn drop(&mut self) {
        // Cerrar el handle suelta el oplock: Windows termina la petición pendiente (si aún lo
        // estaba) y deja pasar a quien esperaba la confirmación.
        // SAFETY: `file` es nuestro y solo se cierra aquí, una vez.
        let _ = unsafe { CloseHandle(self.file) };
        // Windows escribe en `request` al terminar la petición y después señala el evento. Si
        // la petición falló al pedirla, el evento no se señala nunca, pero tampoco hay nada
        // pendiente. Si no llega a señalarse, `request` no se libera: más vale perder su memoria
        // que dejar que Windows escriba en memoria ya liberada.
        // SAFETY: el evento es nuestro y vive hasta el `CloseHandle` de abajo.
        let finished = unsafe { WaitForSingleObject(self.event, RELEASE_WAIT_MS) } == WAIT_OBJECT_0;
        if finished {
            // SAFETY: `request` salió de `Box::into_raw` y Windows ya no lo usa; se libera una
            // sola vez.
            drop(unsafe { Box::from_raw(self.request) });
        }
        // SAFETY: el evento es nuestro y solo se cierra aquí, una vez.
        let _ = unsafe { CloseHandle(self.event) };
    }
}

/// Ejecuta `query` en otro hilo con el oplock puesto y devuelve su resultado. Falla si tarda
/// [`QUERY_LIMIT`] o más (se quedó esperando a que el dueño confirmara la ruptura) o si no llegó
/// a romper el oplock (no abrió el archivo para leerlo: el test no probaría nada). Si se cuelga,
/// suelta el oplock antes de fallar, para que el hilo termine.
pub fn query_with_oplock<T: Send + 'static>(
    oplock: Oplock,
    query: impl FnOnce() -> T + Send + 'static,
) -> T {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(query());
    });
    match receiver.recv_timeout(QUERY_LIMIT) {
        Ok(result) => {
            assert!(
                oplock.broken(),
                "la consulta no abrió el archivo para leerlo: el oplock sigue entero"
            );
            result
        }
        Err(_) => {
            drop(oplock);
            let late = receiver.recv_timeout(QUERY_LIMIT).is_ok();
            panic!(
                "la consulta se colgó más de {QUERY_LIMIT:?} esperando al dueño del oplock \
                 (al soltarlo, {})",
                if late {
                    "terminó"
                } else {
                    "siguió sin terminar"
                }
            );
        }
    }
}
