//! El servicio de verdad, por su named pipe. El cliente del pipe comprueba antes de nada que al otro lado
//! está el servicio de ReWALL.

use std::time::Duration;

use rewall_ipc::client::{handshake, read_notice, read_response, send_query};
use rewall_ipc::{IpcError, Notice, PageLimit, QueryRequest, Refusal, Response};
use rewall_sys::pipe::{ConnectError, Endpoint, PipeClient};

use crate::link::{Notices, Service};
use crate::state::Down;

/// Lo que tiene el servicio para cada paso de la conversación.
const LIMIT: Duration = Duration::from_secs(5);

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
