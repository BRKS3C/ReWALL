//! El cuerpo de un mensaje: JSON con topes ([`MAX_TEXT_BYTES`], [`MAX_LIST_ITEMS`],
//! [`MAX_DEPTH`]).
//!
//! Se comprueban en una primera pasada que recorre el JSON sin guardar nada. Así valen para
//! cualquier lista y cualquier texto de los tipos que viajan, también para los que se les añadan, y
//! ningún dato se crea hasta saber que está dentro.

use std::cell::Cell;
use std::fmt;
use std::io::{self, Write};

use serde::de::{DeserializeOwned, DeserializeSeed, Error, MapAccess, SeqAccess, Visitor};
use serde::{Deserializer, Serialize};

use crate::error::{IpcError, Limit};
use crate::limits::{MAX_DEPTH, MAX_LIST_ITEMS, MAX_TEXT_BYTES};

/// Lee un mensaje. Detrás no puede haber nada más.
pub(crate) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, IpcError> {
    check_limits(body)?;
    serde_json::from_slice(body).map_err(|e| malformed(&e))
}

/// Escribe un mensaje de `max` bytes como mucho, dentro de los topes que comprueba [`decode`].
pub(crate) fn encode<T: Serialize + ?Sized>(message: &T, max: usize) -> Result<Vec<u8>, IpcError> {
    let mut body = Bounded {
        bytes: Vec::new(),
        max,
        full: false,
    };
    let written = serde_json::to_writer(&mut body, message);
    if body.full {
        return Err(IpcError::TooLarge { max });
    }
    // Sin tope de por medio, escribir en memoria no falla: solo podría un tipo que JSON no admite.
    written.map_err(|e| malformed(&e))?;
    check_limits(&body.bytes)?;
    Ok(body.bytes)
}

/// Dónde deja de entenderse. El mensaje de `serde_json` cita lo que ha llegado: no se guarda.
fn malformed(error: &serde_json::Error) -> IpcError {
    IpcError::Malformed {
        line: error.line(),
        column: error.column(),
    }
}

/// Un búfer que no pasa de `max` bytes: un mensaje enorme se deja a medias, no se escribe entero
/// para luego medirlo.
struct Bounded {
    bytes: Vec<u8>,
    max: usize,
    full: bool,
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.max - self.bytes.len() {
            self.full = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Recorre el JSON y comprueba sus topes.
fn check_limits(body: &[u8]) -> Result<(), IpcError> {
    let broken = Cell::new(None);
    let mut json = serde_json::Deserializer::from_slice(body);
    let root = Value {
        levels: MAX_DEPTH,
        broken: &broken,
    };
    root.deserialize(&mut json).map_err(|e| {
        broken
            .get()
            .map_or_else(|| malformed(&e), IpcError::OverLimit)
    })
}

/// Un valor cualquiera, del que solo se miran los topes.
#[derive(Clone, Copy)]
struct Value<'a> {
    /// Los niveles que aún puede abrir.
    levels: usize,
    /// El tope que se ha pasado: un error de `serde` solo lleva texto.
    broken: &'a Cell<Option<Limit>>,
}

impl Value<'_> {
    fn over<E: Error>(self, limit: Limit) -> E {
        self.broken.set(Some(limit));
        E::custom("tope")
    }

    /// Lo que hay dentro de una lista o de un objeto.
    fn inside<E: Error>(self) -> Result<Self, E> {
        match self.levels.checked_sub(1) {
            Some(levels) => Ok(Self { levels, ..self }),
            None => Err(self.over(Limit::Depth)),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Value<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Value<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }

    fn visit_unit<E: Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: Error>(self, text: &str) -> Result<(), E> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(self.over(Limit::Text));
        }
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut list: A) -> Result<(), A::Error> {
        let inside = self.inside()?;
        let mut items = 0;
        while list.next_element_seed(inside)?.is_some() {
            items += 1;
            if items > MAX_LIST_ITEMS {
                return Err(self.over(Limit::List));
            }
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<(), A::Error> {
        let inside = self.inside()?;
        let mut items = 0;
        while fields.next_key_seed(inside)?.is_some() {
            fields.next_value_seed(inside)?;
            items += 1;
            if items > MAX_LIST_ITEMS {
                return Err(self.over(Limit::List));
            }
        }
        Ok(())
    }
}
