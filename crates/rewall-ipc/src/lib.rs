//! Protocolo del named pipe de ReWALL (`PLANS.md`, "Named pipe (fase 2)", D10): los mensajes entre
//! el servicio y sus clientes (la bandeja, la ventana y la CLI). Rust puro, sin Windows y sin pipe:
//! todo va sobre [`Read`](std::io::Read) y [`Write`](std::io::Write).
//!
//! - **Trama**: la longitud del cuerpo (`u32`, *little-endian*) y el cuerpo, JSON en UTF-8. La
//!   longitud se compara con el tope del mensaje ([`MAX_HELLO_BYTES`], [`MAX_REQUEST_BYTES`],
//!   [`MAX_RESPONSE_BYTES`]) antes de leer nada más, y la memoria crece con lo que llega, no con lo
//!   que se anuncia.
//! - **Una conexión**: los dos lados dicen su versión ([`client::handshake`],
//!   [`server::handshake`]); después, a cada petición le sigue su respuesta, en orden. Tras
//!   [`QueryRequest::Subscribe`] solo viajan avisos ([`Notice`]), del servicio al cliente: para
//!   preguntar otra cosa se abre otra conexión.
//! - **Consultas y cambios son tipos distintos**: el servicio lee un [`Request`], y de un cambio
//!   ([`UnverifiedChange`]) no puede ver qué pide sin un [`VerifiedClient`].
//! - **Viajan datos, no frases** (R42): [`Diagnosis`](rewall_diag::Diagnosis),
//!   [`StatusReport`](rewall_diag::StatusReport) y los motivos ([`Refusal`]); el idioma lo pone el
//!   cliente. Los nombres y las rutas que llevan son de fuera y llegan sin limpiar: antes de
//!   enseñarlos, [`display_text`](rewall_diag::display_text).
//! - **Topes**: los textos, las listas y los niveles del JSON ([`MAX_TEXT_BYTES`],
//!   [`MAX_LIST_ITEMS`], [`MAX_DEPTH`]) se comprueban al leer, antes de crear ningún dato, y al
//!   escribir, para no mandar lo que el otro lado va a rechazar.
//!
//! Los tiempos límite y el número de clientes son del pipe, no de este crate.

#![forbid(unsafe_code)]

mod change;
pub mod client;
mod error;
mod frame;
mod hello;
mod json;
mod limits;
mod program;
mod refusal;
mod request;
mod response;
pub mod server;

pub use change::{ChangeRequest, UnverifiedChange, VerifiedClient};
pub use error::{IpcError, Limit};
pub use hello::PROTOCOL_VERSION;
pub use limits::{
    MAX_DEPTH, MAX_HELLO_BYTES, MAX_LIST_ITEMS, MAX_PROGRAM_PATH_UNITS, MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES, MAX_TEXT_BYTES,
};
pub use program::{BadProgramPath, ProgramPath};
pub use refusal::Refusal;
pub use request::{ExplainRequest, PageLimit, QueryRequest, Request, Target, Transport};
pub use response::{BlockBrief, BlockEntry, BlockId, HistoryPage, Notice, Response};

#[cfg(test)]
mod tests;
