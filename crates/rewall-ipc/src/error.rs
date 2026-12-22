//! Por qué falló una conversación por el pipe.

use std::{fmt, io};

use rewall_model::{Lang, tr};

/// Un mensaje que no se pudo leer o escribir. Tras cualquiera de ellos al **leer**, la conexión no se
/// puede seguir usando: se cierra. Al escribir, si el mensaje no cabe ([`Self::TooLarge`],
/// [`Self::OverLimit`]) no ha salido ni un byte, y se puede mandar otro.
///
/// No repite nada de lo que ha mandado el otro lado. `Display` va en español, para los tests y el
/// desarrollo; al usuario se le enseña [`Self::text`].
#[derive(Debug)]
pub enum IpcError {
    /// Falló el transporte.
    Io(io::Error),
    /// El otro lado cerró la conexión cuando le tocaba hablar.
    Closed,
    /// Una trama de longitud cero.
    Empty,
    /// Pasa del tope de ese mensaje.
    TooLarge { max: usize },
    /// La conexión se cortó en medio de una trama.
    Truncated,
    /// No es JSON o no es el mensaje que toca, y dónde deja de serlo.
    Malformed { line: usize, column: usize },
    /// Es JSON, pero pasa de uno de los topes de su contenido.
    OverLimit(Limit),
    /// El otro lado habla otra versión del protocolo.
    VersionMismatch { ours: u32, theirs: u32 },
}

/// Los topes del contenido de un mensaje.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    /// [`MAX_TEXT_BYTES`](crate::MAX_TEXT_BYTES).
    Text,
    /// [`MAX_LIST_ITEMS`](crate::MAX_LIST_ITEMS).
    List,
    /// [`MAX_DEPTH`](crate::MAX_DEPTH).
    Depth,
}

impl IpcError {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match self {
            Self::Io(error) => tr!(
                lang,
                "falló la comunicación con ReWALL: {error}",
                "communication with ReWALL failed: {error}"
            ),
            Self::Closed => fixed(
                "ReWALL cerró la conexión sin contestar",
                "ReWALL closed the connection without answering",
            ),
            Self::Empty => fixed("llegó un mensaje vacío", "an empty message arrived"),
            Self::TooLarge { max } => tr!(
                lang,
                "el mensaje pasa del máximo de {max} bytes",
                "the message is over the maximum of {max} bytes"
            ),
            Self::Truncated => fixed(
                "la conexión se cortó en medio de un mensaje",
                "the connection was cut in the middle of a message",
            ),
            Self::Malformed { line, column } => tr!(
                lang,
                "no se entiende el mensaje (línea {line}, columna {column})",
                "the message cannot be understood (line {line}, column {column})"
            ),
            Self::OverLimit(Limit::Text) => fixed(
                "el mensaje lleva un texto demasiado largo",
                "the message has a text that is too long",
            ),
            Self::OverLimit(Limit::List) => fixed(
                "el mensaje lleva una lista demasiado larga",
                "the message has a list that is too long",
            ),
            Self::OverLimit(Limit::Depth) => fixed(
                "el mensaje tiene demasiados niveles",
                "the message has too many levels",
            ),
            Self::VersionMismatch { ours, theirs } => tr!(
                lang,
                "este programa y el servicio de ReWALL son de versiones distintas (protocolos \
                 {ours} y {theirs}): actualiza ReWALL",
                "this program and the ReWALL service are different versions (protocols {ours} and \
                 {theirs}): update ReWALL"
            ),
        }
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

impl std::error::Error for IpcError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for IpcError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
