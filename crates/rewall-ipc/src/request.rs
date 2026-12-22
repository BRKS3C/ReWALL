//! Lo que un cliente le pide al servicio.

use std::net::IpAddr;
use std::num::NonZeroU16;

use rewall_diag::Query;
use serde::{Deserialize, Serialize};

use crate::change::UnverifiedChange;
use crate::program::ProgramPath;
use crate::response::BlockId;

/// Una petición, como la lee el servicio ([`crate::server::read_request`]). El cliente las manda con
/// [`crate::client::send_query`] y [`crate::client::send_change`].
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Se atiende a cualquier usuario de la sesión, y cada uno recibe solo lo de sus programas y lo
    /// del sistema (D19). De quién es lo dice el pipe, nunca el mensaje.
    Query(QueryRequest),
    /// Se atiende solo a la interfaz de ReWALL.
    Change(UnverifiedChange),
}

/// Una consulta: no cambia nada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum QueryRequest {
    /// Qué cortafuegos hay en el PC. Contesta [`Response::Status`](crate::Response::Status).
    Status,
    /// Los bloqueos, del `id` más alto al más bajo. Contesta
    /// [`Response::History`](crate::Response::History).
    History {
        /// Desde ese `id`, incluido, hacia abajo: [`HistoryPage::next`](crate::HistoryPage::next)
        /// para seguir o el de un aviso para ver ese bloqueo. `None`, desde el último.
        ///
        /// Si ya no está o es de otro usuario, la página empieza en el siguiente, sin decir cuál de
        /// las dos cosas pasa: quien quería justo ese mira si el primero lleva su `id`.
        from: Option<BlockId>,
        limit: PageLimit,
    },
    /// Qué le pasa a un programa. Contesta
    /// [`Response::Explanation`](crate::Response::Explanation).
    Explain(ExplainRequest),
    /// Recibir avisos. Contesta [`Response::Subscribed`](crate::Response::Subscribed), y desde ahí
    /// la conexión solo lleva [`Notice`](crate::Notice).
    Subscribe,
}

/// Cuántas entradas del historial caben en una página, de 1 a [`Self::MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u16")]
pub struct PageLimit(NonZeroU16);

impl PageLimit {
    pub const MAX: Self = Self(NonZeroU16::new(100).unwrap());

    /// `None` si es cero o pasa de [`Self::MAX`].
    pub fn new(limit: u16) -> Option<Self> {
        NonZeroU16::new(limit)
            .filter(|&n| n <= Self::MAX.0)
            .map(Self)
    }

    pub fn get(self) -> u16 {
        self.0.get()
    }
}

impl TryFrom<u16> for PageLimit {
    type Error = &'static str;

    fn try_from(limit: u16) -> Result<Self, Self::Error> {
        Self::new(limit).ok_or("PageLimit")
    }
}

/// Una explicación sin evento: lo que `rewall why <programa>` acepta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainRequest {
    /// Solo texto: el servicio no la abre ([`ProgramPath`]).
    pub program: ProgramPath,
    pub transport: Transport,
    /// A dónde quiere salir. `None`, a un sitio de internet cualquiera.
    pub to: Option<Target>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

/// El destino de una conexión.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub addr: IpAddr,
    pub port: Option<u16>,
}

impl ExplainRequest {
    /// La consulta del motor ([`rewall_diag::explain_program`]), igual que la de la CLI.
    pub fn to_query(&self) -> Query {
        let query = Query::outbound_tcp(self.program.as_text());
        Query {
            ip_protocol: Some(match self.transport {
                Transport::Tcp => 6,
                Transport::Udp => 17,
            }),
            remote_addr: self.to.map(|to| to.addr),
            remote_port: self.to.and_then(|to| to.port),
            loopback: self
                .to
                .map_or(query.loopback, |to| Some(to.addr.is_loopback())),
            ..query
        }
    }
}
