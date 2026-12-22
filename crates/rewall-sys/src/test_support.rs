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
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, HANDLE, WAIT_OBJECT_0, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::{DeviceIoControl, OVERLAPPED};
use windows::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ,
    OPLOCK_LEVEL_CACHE_WRITE, REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER,
    REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::core::PCWSTR;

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
