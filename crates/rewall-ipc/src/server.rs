//! El lado del servicio. Todo lo que lee viene de un proceso cualquiera de la sesión.

use std::io::{Read, Write};

use crate::error::IpcError;
use crate::frame::{read_frame, write_frame};
use crate::limits::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use crate::request::Request;
use crate::response::{Notice, Response};
use crate::{hello, json};

/// Lee la versión del cliente y contesta con la del servicio, **también si no coinciden**: así el
/// cliente puede decir que hay que actualizar. Es lo primero de cada conexión; si falla, se cierra.
pub fn handshake(channel: &mut (impl Read + Write + ?Sized)) -> Result<(), IpcError> {
    let theirs = hello::receive(channel)?;
    hello::send(channel)?;
    hello::check(theirs)
}

/// La siguiente petición, o `None` si el cliente ha terminado. Tras un error, la conexión se cierra.
pub fn read_request(reader: &mut (impl Read + ?Sized)) -> Result<Option<Request>, IpcError> {
    match read_frame(reader, MAX_REQUEST_BYTES)? {
        Some(body) => json::decode(&body).map(Some),
        None => Ok(None),
    }
}

/// Si la respuesta no cabe ([`IpcError::TooLarge`], [`IpcError::OverLimit`]) no se ha escrito nada:
/// se manda en su lugar [`Refusal::TooLarge`](crate::Refusal::TooLarge).
pub fn send_response(
    writer: &mut (impl Write + ?Sized),
    response: &Response,
) -> Result<(), IpcError> {
    write_frame(writer, response, MAX_RESPONSE_BYTES)
}

/// Igual que [`send_response`]: un aviso que no cabe no se ha escrito, y hay que mandar otro más
/// corto, no callarlo.
pub fn send_notice(writer: &mut (impl Write + ?Sized), notice: &Notice) -> Result<(), IpcError> {
    write_frame(writer, notice, MAX_RESPONSE_BYTES)
}
