//! Leer y escribir en un pipe con un tiempo límite que se puede cortar desde otro hilo.
//!
//! Toda la E/S es asíncrona (`FILE_FLAG_OVERLAPPED`) y se espera a tres cosas a la vez: que termine,
//! que se acabe el tiempo o que alguien pare. En los dos últimos casos se cancela y **se espera a que
//! Windows la suelte** antes de volver: hasta entonces puede escribir en la memoria que se le dio.

use std::io::{self, ErrorKind, Read, Write};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, HANDLE, WAIT_EVENT, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe, PeekNamedPipe};
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::core::{Error, PCWSTR};

use crate::handle::raw;

/// Lo más que se le pide a Windows de una vez.
const MAX_CHUNK: usize = 64 * 1024;

/// Un evento de Windows que, una vez puesto, sigue puesto hasta que se quita.
pub(super) struct Event(OwnedHandle);

impl Event {
    pub(super) fn new() -> io::Result<Self> {
        // SAFETY: sin atributos de seguridad ni nombre: nadie más lo puede abrir.
        let event =
            unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|e| io_error(&e))?;
        // SAFETY: el handle lo acaba de crear `CreateEventW` y nadie más lo cierra.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(event.0) }))
    }

    pub(super) fn set(&self) {
        // SAFETY: el evento es nuestro y sigue abierto. Con un evento válido no falla.
        let _ = unsafe { SetEvent(raw(&self.0)) };
    }

    pub(super) fn reset(&self) {
        // SAFETY: igual que en `set`.
        let _ = unsafe { ResetEvent(raw(&self.0)) };
    }

    pub(super) fn is_set(&self) -> bool {
        // SAFETY: el evento es nuestro y sigue abierto; no se espera.
        unsafe { WaitForSingleObject(raw(&self.0), 0) == WAIT_OBJECT_0 }
    }
}

/// Espera a que se ponga uno de `events` (64 como mucho) y dice cuál, el primero si hay varios.
/// `None` si antes llega `deadline`.
pub(super) fn wait_any(events: &[&Event], deadline: Option<Instant>) -> io::Result<Option<usize>> {
    let handles: Vec<HANDLE> = events.iter().map(|event| raw(&event.0)).collect();
    loop {
        let millis = match deadline {
            None => INFINITE,
            Some(deadline) => millis_until(deadline),
        };
        // SAFETY: los eventos viven durante la llamada, porque están prestados.
        match unsafe { WaitForMultipleObjects(&handles, false, millis) } {
            WAIT_FAILED => return Err(io::Error::last_os_error()),
            WAIT_TIMEOUT if deadline.is_some_and(|deadline| Instant::now() >= deadline) => {
                return Ok(None);
            }
            // El reloj de la espera y el de `Instant` no van a la par: aún queda un poco.
            WAIT_TIMEOUT => {}
            WAIT_EVENT(index) => {
                // Con eventos, Windows solo contesta el lugar de uno de ellos.
                let index = usize::try_from(index).ok();
                return match index.filter(|&index| index < events.len()) {
                    Some(index) => Ok(Some(index)),
                    None => Err(io::Error::other("WaitForMultipleObjects")),
                };
            }
        }
    }
}

/// Los milisegundos que faltan, hacia arriba y sin llegar a [`INFINITE`].
fn millis_until(deadline: Instant) -> u32 {
    let left = deadline.saturating_duration_since(Instant::now());
    u32::try_from(left.as_nanos().div_ceil(1_000_000))
        .unwrap_or(INFINITE)
        .min(INFINITE - 1)
}

/// Un extremo del pipe, del servidor o del cliente.
pub(super) struct Stream {
    pipe: OwnedHandle,
    /// Se pone cuando termina la operación en marcha.
    done: Event,
    /// Lo que Windows usa mientras hay una operación en marcha. Sale de `Box::into_raw` y se libera en
    /// `Drop`, cuando ya no hay ninguna: mientras tanto Rust no lo toca.
    overlapped: *mut OVERLAPPED,
    /// Hay una conexión pedida ([`Self::start_connect`]) sin recoger.
    connecting: bool,
    /// Al ponerse, corta cualquier espera.
    stop: Arc<Event>,
}

// SAFETY: solo falta por el puntero a `overlapped`, que es memoria propia. Las operaciones terminan
// poniendo un evento, no con una llamada en el hilo que las pidió, y se pueden cancelar y recoger
// desde cualquier otro.
unsafe impl Send for Stream {}

impl Stream {
    /// `pipe` está abierto con `FILE_FLAG_OVERLAPPED` y sin ninguna operación en marcha.
    pub(super) fn new(pipe: OwnedHandle, stop: Arc<Event>) -> io::Result<Self> {
        let done = Event::new()?;
        Ok(Self {
            pipe,
            done,
            overlapped: Box::into_raw(Box::default()),
            connecting: false,
            stop,
        })
    }

    pub(super) fn handle(&self) -> &OwnedHandle {
        &self.pipe
    }

    /// El evento que se pone cuando llega un cliente.
    pub(super) fn connected(&self) -> &Event {
        &self.done
    }

    /// Prepara `overlapped` para una operación nueva. No hay ninguna en marcha.
    fn prepare(&mut self) -> *mut OVERLAPPED {
        self.done.reset();
        let fresh = OVERLAPPED {
            hEvent: raw(&self.done.0),
            ..OVERLAPPED::default()
        };
        // SAFETY: salió de `Box::into_raw`, sigue sin liberar y Windows no lo usa, porque no hay
        // ninguna operación en marcha.
        unsafe { self.overlapped.write(fresh) };
        self.overlapped
    }

    /// Espera a que Windows suelte la operación en marcha y dice cómo terminó.
    fn collect(&mut self) -> Result<usize, Error> {
        let mut bytes = 0u32;
        // SAFETY: el pipe está abierto y `overlapped` es el de su única operación, pedida o ya
        // terminada; esperar es lo que garantiza que Windows no lo usa más.
        unsafe { GetOverlappedResult(raw(&self.pipe), self.overlapped, &mut bytes, true) }?;
        Ok(usize::try_from(bytes).unwrap_or(0))
    }

    fn cancel(&mut self) {
        // SAFETY: el pipe está abierto y `overlapped` es el de su única operación. Si ya había
        // terminado, da un error que no importa.
        let _ = unsafe { CancelIoEx(raw(&self.pipe), Some(self.overlapped.cast_const())) };
    }

    /// Hace una operación y espera a que termine, a `deadline` o a que se pare.
    ///
    /// # Safety
    /// `start` pide **una** operación asíncrona sobre el handle que recibe, con el `OVERLAPPED` que
    /// recibe y con memoria que vive hasta que vuelva esta función.
    unsafe fn run(
        &mut self,
        deadline: Option<Instant>,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> Result<(), Error>,
    ) -> io::Result<usize> {
        // Antes de empezar, y no solo al esperar: un cliente que manda un byte cada vez no hace
        // esperar nunca, y tampoco puede alargar el plazo.
        if self.stop.is_set() {
            return Err(stopped());
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(timed_out());
        }
        let overlapped = self.prepare();
        if let Err(error) = start(raw(&self.pipe), overlapped)
            && !is(&error, ERROR_IO_PENDING)
        {
            return Err(io_error(&error));
        }
        let interrupted = match wait_any(&[&*self.stop, &self.done], deadline) {
            Ok(Some(1)) => None,
            Ok(Some(_)) => Some(stopped()),
            Ok(None) => Some(timed_out()),
            Err(error) => Some(error),
        };
        if interrupted.is_some() {
            self.cancel();
        }
        match (self.collect(), interrupted) {
            // Terminó justo antes de cancelarla: lo que haya leído o escrito cuenta.
            (Ok(bytes), _) => Ok(bytes),
            (Err(_), Some(why)) => Err(why),
            (Err(error), None) => Err(io_error(&error)),
        }
    }

    fn read(&mut self, buffer: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        let len = buffer.len().min(MAX_CHUNK);
        let buffer = &mut buffer[..len];
        if buffer.is_empty() {
            return Ok(0);
        }
        // SAFETY: pide una sola lectura, y `buffer` está prestado hasta que vuelva `run`.
        let read = unsafe {
            self.run(deadline, |pipe, overlapped| {
                ReadFile(pipe, Some(buffer), None, Some(overlapped))
            })
        };
        match read {
            // El otro lado ha cerrado: es el final, no un fallo.
            Err(error) if is_closed(&error) => Ok(0),
            read => read,
        }
    }

    fn write(&mut self, buffer: &[u8], deadline: Option<Instant>) -> io::Result<usize> {
        let buffer = &buffer[..buffer.len().min(MAX_CHUNK)];
        if buffer.is_empty() {
            return Ok(0);
        }
        // SAFETY: pide una sola escritura, y `buffer` está prestado hasta que vuelva `run`.
        unsafe {
            self.run(deadline, |pipe, overlapped| {
                WriteFile(pipe, Some(buffer), None, Some(overlapped))
            })
        }
    }

    /// ¿Sigue ahí el otro lado? No lee nada ni espera. También es `true` si ha cerrado y aún queda
    /// algo suyo por leer.
    pub(super) fn is_open(&mut self) -> bool {
        // SAFETY: el pipe está abierto y no hay ninguna operación en marcha; sin memoria de salida.
        unsafe { PeekNamedPipe(raw(&self.pipe), None, 0, None, None, None) }.is_ok()
    }

    /// Servidor: empieza a esperar a un cliente. Cuando llegue se pone [`Self::connected`], y se
    /// recoge con [`Self::finish_connect`].
    pub(super) fn start_connect(&mut self) -> io::Result<()> {
        let overlapped = self.prepare();
        // SAFETY: el pipe es de un servidor y no tiene ninguna operación en marcha; `overlapped` vive
        // hasta que termine esta (`Drop`).
        match unsafe { ConnectNamedPipe(raw(&self.pipe), Some(overlapped)) } {
            Ok(()) => self.done.set(),
            Err(error) if is(&error, ERROR_IO_PENDING) => self.connecting = true,
            // Llegó antes de empezar a esperar, y puede que hasta se haya ido.
            Err(error) if is(&error, ERROR_PIPE_CONNECTED) || is(&error, ERROR_NO_DATA) => {
                self.done.set();
            }
            Err(error) => return Err(io_error(&error)),
        }
        Ok(())
    }

    /// Servidor: recoge la espera de [`Self::start_connect`], ya terminada.
    pub(super) fn finish_connect(&mut self) -> io::Result<()> {
        if self.connecting {
            self.connecting = false;
            self.collect().map_err(|error| io_error(&error))?;
        }
        Ok(())
    }

    /// Servidor: echa al cliente y deja el pipe listo para otro. Lo que el cliente no haya leído se
    /// pierde.
    pub(super) fn disconnect(&mut self) {
        // SAFETY: el pipe es de un servidor y no tiene ninguna operación en marcha. Si no había
        // ningún cliente, da un error que no importa.
        let _ = unsafe { DisconnectNamedPipe(raw(&self.pipe)) };
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        if self.connecting {
            self.cancel();
            let _ = self.collect();
        }
        // SAFETY: salió de `Box::into_raw`, solo se libera aquí y no queda ninguna operación en
        // marcha: `run` siempre espera a la suya y la de conectar se acaba de recoger.
        drop(unsafe { Box::from_raw(self.overlapped) });
    }
}

/// Un pipe durante un tiempo límite, para leer y escribir en él con `rewall-ipc`.
///
/// El plazo es para **todo** lo que se haga con él, no para cada lectura: un cliente que manda un byte
/// de vez en cuando no lo alarga. Pasado el plazo da [`ErrorKind::TimedOut`], y si el servidor para,
/// [`ErrorKind::ConnectionAborted`]; tras cualquiera de los dos, la conexión se cierra.
pub struct PipeIo<'a> {
    stream: &'a mut Stream,
    /// `None`: sin límite.
    deadline: Option<Instant>,
}

impl<'a> PipeIo<'a> {
    pub(super) fn within(stream: &'a mut Stream, limit: Duration) -> Self {
        let now = Instant::now();
        // Un límite que no cabe en el reloj se queda en un día: nunca es "sin límite".
        let day = Duration::from_secs(24 * 60 * 60);
        Self {
            stream,
            deadline: Some(now.checked_add(limit).unwrap_or(now + day)),
        }
    }

    pub(super) fn unlimited(stream: &'a mut Stream) -> Self {
        Self {
            stream,
            deadline: None,
        }
    }
}

impl Read for PipeIo<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buffer, self.deadline)
    }
}

impl Write for PipeIo<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.stream.write(buffer, self.deadline)
    }

    /// No espera a que el otro lado lea: `FlushFileBuffers` no tiene límite de tiempo.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn is(error: &Error, code: WIN32_ERROR) -> bool {
    WIN32_ERROR::from_error(error) == Some(code)
}

/// El otro lado ha cerrado el pipe.
fn is_closed(error: &io::Error) -> bool {
    [ERROR_BROKEN_PIPE, ERROR_PIPE_NOT_CONNECTED, ERROR_NO_DATA]
        .iter()
        .any(|code| error.raw_os_error() == i32::try_from(code.0).ok())
}

/// Un error de Windows, con su número de Win32 si lo tiene (así la biblioteca estándar sabe qué
/// clase de error es).
pub(super) fn io_error(error: &Error) -> io::Error {
    match WIN32_ERROR::from_error(error).and_then(|code| i32::try_from(code.0).ok()) {
        Some(code) => io::Error::from_raw_os_error(code),
        None => io::Error::other(error.message()),
    }
}

fn timed_out() -> io::Error {
    ErrorKind::TimedOut.into()
}

fn stopped() -> io::Error {
    ErrorKind::ConnectionAborted.into()
}
