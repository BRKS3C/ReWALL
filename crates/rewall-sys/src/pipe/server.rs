//! El servidor: las instancias del pipe y sus conexiones.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read};
use std::mem::ManuallyDrop;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::core::Error;

use super::endpoint::Endpoint;
use super::error::ServerError;
use super::peer::Peer;
use super::security::sddl;
use super::stream::{Event, PipeIo, Stream, io_error, wait_any};
use crate::security::SecurityDescriptor;

/// Las conexiones que caben a la vez.
pub const MAX_CLIENTS: usize = 32;

/// Las conexiones que caben a la vez de un mismo usuario: un programa que las acapare no deja sin
/// servicio a los demás usuarios.
pub const MAX_CLIENTS_PER_USER: usize = 8;

/// Lo que se le da a un cliente para que un mensaje, del saludo a una respuesta, llegue o salga entero.
/// Entre programas del mismo PC sobra: solo lo agota quien no contesta.
pub const MESSAGE_LIMIT: Duration = Duration::from_secs(5);

/// Windows espera a 64 cosas a la vez como mucho: la parada, una instancia que vuelve y las demás.
const _: () = assert!(MAX_CLIENTS <= 62);

/// Lo que guarda Windows en cada sentido de una conexión hasta que el otro lado lo lee. Lo que no cabe
/// espera en quien escribe: un cliente no puede ocupar más que esto.
const BUFFER_BYTES: u32 = 16 * 1024;

/// El servidor del pipe. Al soltarlo se para, como con [`Stopper::stop`].
pub struct PipeServer {
    /// Las instancias que esperan a un cliente.
    listening: Vec<Stream>,
    shared: Arc<Shared>,
}

/// Lo que comparten el servidor y sus conexiones.
struct Shared {
    stop: Arc<Event>,
    /// Las instancias que ha soltado una conexión.
    free: Mutex<VecDeque<Stream>>,
    /// Hay algo en `free`.
    freed: Event,
    /// Cuántas conexiones tiene cada usuario, por su SID.
    users: Mutex<HashMap<String, usize>>,
    per_user: usize,
}

impl PipeServer {
    /// Crea el pipe. Con [`ServerError::NameTaken`], alguien lo ha creado antes: no se comparte con él.
    pub fn new(endpoint: &Endpoint) -> Result<Self, ServerError> {
        Self::with_limits(endpoint, MAX_CLIENTS, MAX_CLIENTS_PER_USER)
    }

    /// Con otros topes, para llegar a ellos en un test.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(
        endpoint: &Endpoint,
        clients: usize,
        per_user: usize,
    ) -> Result<Self, ServerError> {
        assert!((1..=MAX_CLIENTS).contains(&clients), "{clients}");
        Self::with_limits(endpoint, clients, per_user)
    }

    fn with_limits(
        endpoint: &Endpoint,
        clients: usize,
        per_user: usize,
    ) -> Result<Self, ServerError> {
        let security = SecurityDescriptor::from_sddl(&sddl(endpoint.account()))
            .map_err(|error| io_error(&error))?;
        let stop = Arc::new(Event::new()?);
        let mut free = VecDeque::with_capacity(clients);
        for n in 0..clients {
            let pipe = create_instance(endpoint, &security, clients, n == 0)?;
            free.push_back(Stream::new(pipe, Arc::clone(&stop))?);
        }
        Ok(Self {
            listening: Vec::with_capacity(clients),
            shared: Arc::new(Shared {
                stop,
                free: Mutex::new(free),
                freed: Event::new()?,
                users: Mutex::default(),
                per_user,
            }),
        })
    }

    /// Para pararlo desde otro hilo.
    pub fn stopper(&self) -> Stopper {
        Stopper(Arc::clone(&self.shared.stop))
    }

    /// Espera al siguiente cliente. `None` si se ha parado.
    ///
    /// Un cliente del que no se sabe quién es, o cuyo usuario ya tiene todas sus conexiones, se
    /// desconecta sin más y se sigue esperando.
    ///
    /// Cada conexión se atiende en su propio hilo. Las esperas a un cliente son del hilo que llama
    /// aquí: si termina, Windows las corta, y se vuelven a pedir en la siguiente llamada.
    pub fn accept(&mut self) -> io::Result<Option<Connection>> {
        loop {
            self.listen()?;
            let events: Vec<&Event> = [&*self.shared.stop, &self.shared.freed]
                .into_iter()
                .chain(self.listening.iter().map(Stream::connected))
                .collect();
            let Some(ready) = wait_any(&events, None)? else {
                continue;
            };
            let index = match ready {
                0 => return Ok(None),
                1 => continue,
                ready => ready - 2,
            };
            // Las que vuelven van al final: un cliente que conecta sin parar no deja atrás a otro.
            let mut stream = self.listening.remove(index);
            if stream.finish_connect().is_err() {
                self.shared.release(stream);
                continue;
            }
            let peer = Peer::of_client(stream.handle()).ok();
            match peer.filter(|peer| self.shared.enter(peer.user_sid())) {
                Some(peer) => {
                    return Ok(Some(Connection {
                        stream: ManuallyDrop::new(stream),
                        peer,
                        shared: Arc::clone(&self.shared),
                    }));
                }
                None => self.shared.release(stream),
            }
        }
    }

    /// Pone a esperar las instancias libres.
    fn listen(&mut self) -> io::Result<()> {
        // Antes de mirar: la que vuelva después lo pone otra vez.
        self.shared.freed.reset();
        loop {
            let Some(mut stream) = lock(&self.shared.free).pop_front() else {
                return Ok(());
            };
            if let Err(error) = stream.start_connect() {
                self.shared.release(stream);
                return Err(error);
            }
            self.listening.push(stream);
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        self.shared.stop.set();
    }
}

/// Para el servidor desde cualquier hilo: [`PipeServer::accept`] y lo que estén haciendo las conexiones
/// terminan enseguida, sin esperar a ningún cliente.
#[derive(Clone)]
pub struct Stopper(Arc<Event>);

impl Stopper {
    pub fn stop(&self) {
        self.0.set();
    }
}

impl Shared {
    /// Apunta una conexión de `user`, si le queda sitio.
    fn enter(&self, user: &str) -> bool {
        let mut users = lock(&self.users);
        let count = users.entry(user.to_owned()).or_insert(0);
        if *count < self.per_user {
            *count += 1;
            return true;
        }
        false
    }

    fn leave(&self, user: &str) {
        let mut users = lock(&self.users);
        if let Some(count) = users.get_mut(user) {
            *count -= 1;
            if *count == 0 {
                users.remove(user);
            }
        }
    }

    /// Echa al cliente, si lo hay, y deja la instancia para otro.
    fn release(&self, mut stream: Stream) {
        stream.disconnect();
        lock(&self.free).push_back(stream);
        self.freed.set();
    }
}

/// Un hilo que entró en pánico no deja a medias nada de lo que guardan estos cerrojos.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Una conexión con un cliente. Al soltarla se le desconecta, y lo que no haya leído se pierde: para
/// que le llegue la última respuesta, [`Self::finish`].
pub struct Connection {
    /// Vuelve al servidor al soltar la conexión.
    stream: ManuallyDrop<Stream>,
    peer: Peer,
    shared: Arc<Shared>,
}

impl Connection {
    /// Comprueba con el token de la propia conexión que el cliente es quien dice su número de proceso, y
    /// le quita lo de administrador si ese token no lo es. Solo después de haber leído algo de él. Si
    /// falla, no se le atiende.
    pub fn authenticate(&mut self) -> io::Result<()> {
        let pipe = self.stream.handle();
        self.peer.confirm(pipe).map_err(|error| io_error(&error))
    }

    /// Quién es.
    pub fn peer(&self) -> &Peer {
        &self.peer
    }

    /// Para leer o escribir **un mensaje**, que tiene `limit` ([`MESSAGE_LIMIT`]) para llegar o salir
    /// entero. Pasado ese tiempo da un error, y la conexión se suelta.
    ///
    /// ```no_run
    /// # fn serve(mut connection: rewall_sys::pipe::Connection) -> Result<(), rewall_ipc::IpcError> {
    /// # use rewall_sys::pipe::MESSAGE_LIMIT;
    /// rewall_ipc::server::handshake(&mut connection.within(MESSAGE_LIMIT))?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn within(&mut self, limit: Duration) -> PipeIo<'_> {
        PipeIo::within(&mut self.stream, limit)
    }

    #[cfg(test)]
    pub(super) fn handle(&self) -> &OwnedHandle {
        self.stream.handle()
    }

    /// `false` si el cliente se ha ido. No espera: es para una conexión que solo lleva avisos, donde
    /// no se lee nada que lo diga.
    pub fn is_open(&mut self) -> bool {
        self.stream.is_open()
    }

    /// Termina la conexión dando tiempo al cliente a leer lo último: espera a que cierre él, `limit`
    /// como mucho. Lo que mande mientras tanto se descarta.
    pub fn finish(mut self, limit: Duration) {
        let mut io = self.within(limit);
        let mut ignored = [0; 1024];
        while io.read(&mut ignored).is_ok_and(|n| n > 0) {}
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: solo se saca aquí, y la conexión no se usa más.
        let stream = unsafe { ManuallyDrop::take(&mut self.stream) };
        // Primero el sitio del usuario: si vuelve a conectar en cuanto la instancia esté libre, cabe.
        self.shared.leave(self.peer.user_sid());
        self.shared.release(stream);
    }
}

/// Crea una instancia del pipe. La primera, solo si el nombre está libre.
fn create_instance(
    endpoint: &Endpoint,
    security: &SecurityDescriptor,
    clients: usize,
    first: bool,
) -> Result<OwnedHandle, ServerError> {
    let first_only = if first {
        FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        FILE_FLAGS_AND_ATTRIBUTES(0)
    };
    let attributes = security.attributes();
    // SAFETY: el nombre termina en cero, y él, `attributes` y el descriptor al que apunta viven durante
    // la llamada.
    let pipe = unsafe {
        CreateNamedPipeW(
            endpoint.path(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | first_only,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            u32::try_from(clients).unwrap_or(1),
            BUFFER_BYTES,
            BUFFER_BYTES,
            0,
            Some(&attributes),
        )
    };
    if pipe.is_invalid() {
        let error = Error::from_thread();
        // Con el nombre cogido, Windows contesta una cosa u otra según la ACL y las instancias del otro.
        let taken = matches!(
            WIN32_ERROR::from_error(&error),
            Some(ERROR_ACCESS_DENIED | ERROR_PIPE_BUSY)
        );
        return Err(if first && taken {
            ServerError::NameTaken
        } else {
            io_error(&error).into()
        });
    }
    // SAFETY: el handle lo acaba de crear `CreateNamedPipeW` y nadie más lo cierra.
    Ok(unsafe { OwnedHandle::from_raw_handle(pipe.0) })
}
