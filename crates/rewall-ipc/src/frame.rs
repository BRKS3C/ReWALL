//! La trama: la longitud del cuerpo (`u32`, *little-endian*) y el cuerpo.

use std::io::{ErrorKind, Read, Write};

use serde::Serialize;

use crate::error::IpcError;
use crate::json;

/// Los bytes de la longitud.
const HEADER: usize = size_of::<u32>();

/// Lee el cuerpo de una trama de `max` bytes como mucho. `None` si el otro lado cerró la conexión
/// entre dos tramas.
pub(crate) fn read_frame(
    reader: &mut (impl Read + ?Sized),
    max: usize,
) -> Result<Option<Vec<u8>>, IpcError> {
    let mut header = [0; HEADER];
    match read_header(reader, &mut header)? {
        0 => return Ok(None),
        HEADER => {}
        _ => return Err(IpcError::Truncated),
    }
    let announced = u32::from_le_bytes(header);
    let len = usize::try_from(announced)
        .ok()
        .filter(|&len| len <= max)
        .ok_or(IpcError::TooLarge { max })?;
    if len == 0 {
        return Err(IpcError::Empty);
    }
    // La memoria crece con lo que llega: anunciar mucho y no mandarlo no la ocupa.
    let mut body = Vec::new();
    reader.take(announced.into()).read_to_end(&mut body)?;
    if body.len() == len {
        Ok(Some(body))
    } else {
        Err(IpcError::Truncated)
    }
}

/// Lee la longitud y devuelve cuántos de sus bytes han llegado antes del final.
fn read_header(
    reader: &mut (impl Read + ?Sized),
    header: &mut [u8; HEADER],
) -> Result<usize, IpcError> {
    let mut filled = 0;
    while filled < HEADER {
        match reader.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(filled)
}

/// Escribe `message` en una trama con un cuerpo de `max` bytes como mucho, de una sola vez. Si no
/// cabe o pasa de algún tope, no escribe nada.
pub(crate) fn write_frame<T: Serialize + ?Sized>(
    writer: &mut (impl Write + ?Sized),
    message: &T,
    max: usize,
) -> Result<(), IpcError> {
    let body = json::encode(message, max)?;
    let len = u32::try_from(body.len()).map_err(|_| IpcError::TooLarge { max })?;
    let mut frame = Vec::with_capacity(HEADER + body.len());
    frame.extend_from_slice(&len.to_le_bytes());
    frame.extend_from_slice(&body);
    writer.write_all(&frame)?;
    writer.flush()?;
    Ok(())
}
