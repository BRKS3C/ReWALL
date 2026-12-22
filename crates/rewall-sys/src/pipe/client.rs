//! El cliente: la bandeja, la ventana y la CLI.

use std::io;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_MODE, OPEN_EXISTING, SECURITY_IDENTIFICATION,
    SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};

use super::endpoint::Endpoint;
use super::error::ConnectError;
use super::security::CLIENT_ACCESS;
use super::stream::{Event, PipeIo, Stream, io_error};
use crate::handle::raw;
use crate::security::owner;

/// Las veces seguidas que se intenta conectar cuando Windows avisa de que hay un hueco.
///
/// Con un programa que conecta sin parar, ese hueco se lo lleva casi siempre él antes de que quien espera
/// se despierte. Insistiendo, a este cliente le toca uno en milésimas de segundo.
const TRIES_PER_TURN: usize = 500;

/// Una conexión con el servicio de ReWALL, ya comprobado que es él.
pub struct PipeClient {
    stream: Stream,
}

impl PipeClient {
    /// Conecta con el servicio. Si todas sus conexiones están ocupadas, espera a que quede una, `limit`
    /// como mucho.
    ///
    /// Antes de volver comprueba quién ha creado el pipe, sin haber leído ni escrito nada. Y mientras
    /// tanto, y después, el servidor solo puede consultar quién es este usuario
    /// (`SECURITY_IDENTIFICATION`), no actuar en su nombre: un pipe falso no gana nada con que se le
    /// conecte un administrador.
    pub fn connect(endpoint: &Endpoint, limit: Duration) -> Result<Self, ConnectError> {
        let started = Instant::now();
        let mut tries = 1;
        let pipe = loop {
            match open_in(endpoint, tries) {
                Err(ConnectError::Busy) => {
                    wait_for_instance(endpoint, limit.saturating_sub(started.elapsed()))?;
                    tries = TRIES_PER_TURN;
                }
                opened => break opened?,
            }
        };
        let owner = owner(&pipe).map_err(|error| io_error(&error))?;
        let mut pid = 0u32;
        // SAFETY: el pipe está abierto y `pid` es una salida válida.
        unsafe { GetNamedPipeServerProcessId(raw(&pipe), &mut pid) }
            .map_err(|error| io_error(&error))?;
        endpoint.check_server(&owner, pid)?;
        Ok(Self {
            stream: Stream::new(pipe, Arc::new(Event::new()?))?,
        })
    }

    /// Para mandar una petición o leer una respuesta: el mensaje tiene `limit` para salir o llegar
    /// entero.
    pub fn within(&mut self, limit: Duration) -> PipeIo<'_> {
        PipeIo::within(&mut self.stream, limit)
    }

    /// Para esperar un aviso (`rewall_ipc::client::read_notice`), que puede tardar días. Si el servicio
    /// para, se cierra la conexión y la espera termina.
    pub fn unlimited(&mut self) -> PipeIo<'_> {
        PipeIo::unlimited(&mut self.stream)
    }
}

/// Abre el pipe, con `tries` intentos seguidos mientras todas las conexiones estén ocupadas.
fn open_in(endpoint: &Endpoint, tries: usize) -> Result<OwnedHandle, ConnectError> {
    for _ in 1..tries {
        match open(endpoint) {
            Err(ConnectError::Busy) => {}
            opened => return opened,
        }
    }
    open(endpoint)
}

/// Abre el pipe pidiendo solo [`CLIENT_ACCESS`], lo que da la ACL, y no `GENERIC_WRITE`, que lleva de más
/// el permiso de crear instancias.
fn open(endpoint: &Endpoint) -> Result<OwnedHandle, ConnectError> {
    // SAFETY: el nombre termina en cero y vive durante la llamada; sin atributos de seguridad (los
    // procesos hijos no heredan el handle) ni plantilla.
    let pipe = unsafe {
        CreateFileW(
            endpoint.path(),
            CLIENT_ACCESS,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            None,
        )
    }
    .map_err(|error| match WIN32_ERROR::from_error(&error) {
        Some(ERROR_FILE_NOT_FOUND) => ConnectError::NotRunning,
        Some(ERROR_PIPE_BUSY) => ConnectError::Busy,
        Some(ERROR_ACCESS_DENIED) => ConnectError::AccessDenied,
        _ => io_error(&error).into(),
    })?;
    // SAFETY: el handle lo acaba de abrir `CreateFileW` y nadie más lo cierra.
    Ok(unsafe { OwnedHandle::from_raw_handle(pipe.0) })
}

/// Espera a que quede una conexión libre. [`ConnectError::Busy`] si no queda en `limit`.
fn wait_for_instance(endpoint: &Endpoint, limit: Duration) -> Result<(), ConnectError> {
    // 0 y `u32::MAX` significan otra cosa para Windows (lo que diga el servidor y para siempre).
    let millis = match u32::try_from(limit.as_millis()) {
        Ok(0) => return Err(ConnectError::Busy),
        Ok(millis) => millis.min(u32::MAX - 1),
        Err(_) => u32::MAX - 1,
    };
    // SAFETY: el nombre termina en cero y vive durante la llamada.
    if unsafe { WaitNamedPipeW(endpoint.path(), millis) }.as_bool() {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    let is = |code: WIN32_ERROR| error.raw_os_error() == i32::try_from(code.0).ok();
    if is(ERROR_FILE_NOT_FOUND) {
        Err(ConnectError::NotRunning)
    } else if error.kind() == io::ErrorKind::TimedOut {
        Err(ConnectError::Busy)
    } else {
        Err(error.into())
    }
}
