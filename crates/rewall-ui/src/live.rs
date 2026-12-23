//! El servicio de verdad, por su named pipe. El cliente del pipe comprueba antes de nada que al otro lado
//! está el servicio de ReWALL.

use std::thread;
use std::time::Duration;

use rewall_ipc::client::{handshake, read_notice, read_response, send_change, send_query};
use rewall_ipc::{
    BlockId, ChangeRequest, IpcError, Notice, PageLimit, ProgramPath, QueryRequest, Refusal,
    Response,
};
use rewall_sys::pipe::{ConnectError, Endpoint, PipeClient};

use crate::browse::{History, collect};
use crate::link::{Notices, Service};
use crate::state::Down;

/// Con el servicio ocupado, lo que se espera antes de volver a pedir una página, y cuántas veces: en ese
/// tiempo el usuario recupera de sobra lo que puede pedir.
const BUSY_WAIT: Duration = Duration::from_millis(500);
const BUSY_TRIES: usize = 30;

/// Lo que tiene el servicio para cada paso de la conversación.
const LIMIT: Duration = Duration::from_secs(5);

/// No se ha podido silenciar o dejar de hacerlo: no hay servicio, ese bloqueo ya no está o el servicio ha dicho que no.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MuteFailed;

/// El servicio de ReWALL.
pub struct Pipe {
    endpoint: Endpoint,
}

impl Pipe {
    pub fn new(endpoint: Endpoint) -> Self {
        Self { endpoint }
    }

    /// Conecta y saluda.
    fn connect(&self) -> Result<PipeClient, Down> {
        let mut client = PipeClient::connect(&self.endpoint, LIMIT).map_err(not_connected)?;
        handshake(&mut client.within(LIMIT)).map_err(not_understood)?;
        Ok(client)
    }

    /// El historial entero de este usuario.
    pub fn history(&self) -> Result<History, Down> {
        collect(|from| {
            let query = QueryRequest::History {
                from,
                limit: PageLimit::MAX,
            };
            for _ in 0..BUSY_TRIES {
                match self.ask(&query)?.1 {
                    Response::History(page) => return Ok(page),
                    // Contesta: se le deja respirar y se vuelve a pedir.
                    Response::Refused(Refusal::Busy) => thread::sleep(BUSY_WAIT),
                    _ => break,
                }
            }
            Err(Down::Unresponsive)
        })
    }

    /// No avisar más del programa del bloqueo `id`.
    pub fn mute(&self, id: BlockId) -> Result<(), MuteFailed> {
        self.set_muted(id, true)
    }

    /// Silencia el programa del bloqueo `id`, o deja de hacerlo. El servicio solo lo acepta de la interfaz
    /// instalada (R30), y solo de los bloqueos que este usuario puede ver (D19).
    pub fn set_muted(&self, id: BlockId, muted: bool) -> Result<(), MuteFailed> {
        let failed = |_| MuteFailed;
        let query = QueryRequest::History {
            from: Some(id),
            limit: PageLimit::new(1).ok_or(MuteFailed)?,
        };
        let (mut client, response) = self.ask(&query).map_err(failed)?;
        let Response::History(page) = response else {
            return Err(MuteFailed);
        };
        // Si ese ya no está, la página trae otro: no vale.
        let entry = page
            .entries
            .into_iter()
            .next()
            .filter(|entry| entry.id == id);
        let path = entry.and_then(|entry| entry.diagnosis.program.nt_path);
        let program = ProgramPath::new(path.ok_or(MuteFailed)?).map_err(|_| MuteFailed)?;
        let change = if muted {
            ChangeRequest::Mute { program }
        } else {
            ChangeRequest::Unmute { program }
        };
        send_change(&mut client.within(LIMIT), &change).map_err(|_| MuteFailed)?;
        match read_response(&mut client.within(LIMIT)) {
            Ok(Response::Done) => Ok(()),
            _ => Err(MuteFailed),
        }
    }

    /// Pregunta `query` en una conexión nueva. Que conteste que está ocupado es contestar.
    fn ask(&self, query: &QueryRequest) -> Result<(PipeClient, Response), Down> {
        let mut client = self.connect()?;
        send_query(&mut client.within(LIMIT), query).map_err(not_understood)?;
        let response = read_response(&mut client.within(LIMIT)).map_err(not_understood)?;
        Ok((client, response))
    }
}

fn not_connected(error: ConnectError) -> Down {
    match error {
        ConnectError::NotRunning => Down::Stopped,
        _ => Down::Unresponsive,
    }
}

fn not_understood(error: IpcError) -> Down {
    match error {
        IpcError::VersionMismatch { .. } => Down::OtherVersion,
        _ => Down::Unresponsive,
    }
}

/// La conexión de los avisos.
pub struct Subscription(PipeClient);

impl Notices for Subscription {
    fn next(&mut self) -> Result<Notice, Down> {
        // Si el servicio para, se cierra la conexión: eso es lo que se ve como parado.
        read_notice(&mut self.0.unlimited()).map_err(|error| match error {
            IpcError::VersionMismatch { .. } => Down::OtherVersion,
            IpcError::Closed | IpcError::Truncated | IpcError::Io(_) => Down::Stopped,
            _ => Down::Unresponsive,
        })
    }
}

impl Service for Pipe {
    type Notices = Subscription;

    fn subscribe(&self) -> Result<Subscription, Down> {
        match self.ask(&QueryRequest::Subscribe)? {
            (client, Response::Subscribed) => Ok(Subscription(client)),
            _ => Err(Down::Unresponsive),
        }
    }

    fn ping(&self) -> Result<(), Down> {
        // La pregunta más barata que pasa por lo que también usa quien vigila.
        let query = QueryRequest::History {
            from: None,
            limit: PageLimit::new(1).ok_or(Down::Unresponsive)?,
        };
        match self.ask(&query)?.1 {
            Response::History(_) | Response::Refused(Refusal::Busy) => Ok(()),
            _ => Err(Down::Unresponsive),
        }
    }
}
