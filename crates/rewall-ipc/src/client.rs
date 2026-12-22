//! El lado del cliente: la bandeja, la ventana y la CLI.
//!
//! Antes de creerse nada, el cliente comprueba que al otro lado del pipe está el servicio de ReWALL;
//! eso es del pipe, no de este crate.

use std::io::{Read, Write};

use serde::Serialize;

use crate::change::ChangeRequest;
use crate::error::IpcError;
use crate::frame::{read_frame, write_frame};
use crate::limits::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use crate::request::QueryRequest;
use crate::response::{Notice, Response};
use crate::{hello, json};

/// Dice la versión del protocolo y comprueba la del servicio. Es lo primero de cada conexión.
pub fn handshake(channel: &mut (impl Read + Write + ?Sized)) -> Result<(), IpcError> {
    hello::send(channel)?;
    hello::check(hello::receive(channel)?)
}

/// Una petición, como la lee el servicio en [`Request`](crate::Request).
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Outgoing<'a> {
    Query(&'a QueryRequest),
    Change(&'a ChangeRequest),
}

pub fn send_query(
    writer: &mut (impl Write + ?Sized),
    query: &QueryRequest,
) -> Result<(), IpcError> {
    write_frame(writer, &Outgoing::Query(query), MAX_REQUEST_BYTES)
}

/// El servicio solo lo atiende si este proceso es la interfaz de ReWALL.
pub fn send_change(
    writer: &mut (impl Write + ?Sized),
    change: &ChangeRequest,
) -> Result<(), IpcError> {
    write_frame(writer, &Outgoing::Change(change), MAX_REQUEST_BYTES)
}

/// La respuesta a la última petición.
pub fn read_response(reader: &mut (impl Read + ?Sized)) -> Result<Response, IpcError> {
    let body = read_frame(reader, MAX_RESPONSE_BYTES)?.ok_or(IpcError::Closed)?;
    json::decode(&body)
}

/// El siguiente aviso, tras [`Response::Subscribed`]. [`IpcError::Closed`] si el servicio ha parado.
pub fn read_notice(reader: &mut (impl Read + ?Sized)) -> Result<Notice, IpcError> {
    let body = read_frame(reader, MAX_RESPONSE_BYTES)?.ok_or(IpcError::Closed)?;
    json::decode(&body)
}
