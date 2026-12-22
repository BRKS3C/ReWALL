//! El primer mensaje de cada lado: su versión del protocolo.

use std::io::{Read, Write};

use serde::{Deserialize, Serialize};

use crate::error::IpcError;
use crate::frame::{read_frame, write_frame};
use crate::json;
use crate::limits::MAX_HELLO_BYTES;

/// La versión del protocolo. Sube con cualquier cambio en un mensaje, también en los tipos de
/// `rewall-diag` y `rewall-model` que viajan: el servicio y sus clientes se instalan juntos, así que
/// solo se entienden dos iguales.
pub const PROTOCOL_VERSION: u32 = 1;

/// **No cambia nunca**, ni él ni la trama: es lo que deja a dos versiones distintas decirse que lo
/// son. Lo que no se conoce se ignora, por si una versión futura le añade algo.
#[derive(Serialize, Deserialize)]
struct Hello {
    protocol: u32,
}

pub(crate) fn send(writer: &mut (impl Write + ?Sized)) -> Result<(), IpcError> {
    let ours = Hello {
        protocol: PROTOCOL_VERSION,
    };
    write_frame(writer, &ours, MAX_HELLO_BYTES)
}

/// La versión del otro lado.
pub(crate) fn receive(reader: &mut (impl Read + ?Sized)) -> Result<u32, IpcError> {
    let body = read_frame(reader, MAX_HELLO_BYTES)?.ok_or(IpcError::Closed)?;
    json::decode::<Hello>(&body).map(|hello| hello.protocol)
}

pub(crate) fn check(theirs: u32) -> Result<(), IpcError> {
    if theirs == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(IpcError::VersionMismatch {
            ours: PROTOCOL_VERSION,
            theirs,
        })
    }
}
