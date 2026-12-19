//! Errores del lector, con el contexto del elemento que falló.

use std::path::PathBuf;

/// Error al leer una copia de `netsh wfp show state`.
///
/// Los que salen de un elemento concreto dicen cuál es y en qué línea está (`context`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetshError {
    #[error("no se pudo leer «{path}»: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Más grande que [`crate::MAX_STATE_BYTES`]: no se lee, para no gastar memoria sin límite.
    #[error("el XML ocupa {size} bytes y el máximo es {max}")]
    TooLarge { size: u64, max: u64 },

    /// `netsh wfp` escribe UTF-8 (con o sin BOM); cualquier otra cosa se rechaza.
    #[error("el XML no es UTF-8 válido (byte {offset}); netsh wfp escribe UTF-8")]
    NotUtf8 { offset: usize },

    #[error("no hay ningún elemento raíz")]
    NoRoot,

    /// Una DTD puede declarar entidades que crecen sin límite, y netsh no la escribe nunca.
    #[error("el XML trae una DTD (<!DOCTYPE …>), que netsh wfp no escribe: se rechaza")]
    Dtd,

    #[error("falta el cierre </{root}> del elemento raíz (¿copia cortada?)")]
    UnclosedRoot { root: String },

    #[error("XML mal formado: {0}")]
    Xml(#[from] roxmltree::Error),

    #[error("la raíz es <{found}> y no <wfpstate>: no es una copia de `netsh wfp show state`")]
    WrongRoot { found: String },

    #[error("{context}: falta <{element}>")]
    Missing {
        context: String,
        element: &'static str,
    },

    #[error("{context}: <{element}> no es válido («{value}»): {reason}")]
    Invalid {
        context: String,
        element: &'static str,
        /// El texto que llegó, recortado a unos pocos caracteres.
        value: String,
        reason: &'static str,
    },
}

/// Longitud máxima del valor que se copia en un [`NetshError::Invalid`].
const MAX_VALUE_CHARS: usize = 64;

/// El texto de un valor no válido, recortado para que un dato enorme no llene el mensaje.
pub(crate) fn shorten(text: &str) -> String {
    let mut chars = text.chars();
    let short: String = chars.by_ref().take(MAX_VALUE_CHARS).collect();
    if chars.next().is_some() {
        format!("{short}…")
    } else {
        short
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_long_values() {
        assert_eq!(shorten("abc"), "abc");
        let long = "x".repeat(1000);
        let short = shorten(&long);
        assert_eq!(short.chars().count(), MAX_VALUE_CHARS + 1);
        assert!(short.ends_with('…'));
    }

    #[test]
    fn messages_carry_context() {
        let err = NetshError::Missing {
            context: "filtro (línea 12)".into(),
            element: "filterId",
        };
        assert_eq!(err.to_string(), "filtro (línea 12): falta <filterId>");
        let err = NetshError::Invalid {
            context: "subcapa {af715b16-1777-40d4-a7ca-3ed388fa5201} (línea 3)".into(),
            element: "weight",
            value: "70000".into(),
            reason: "no es un número de 16 bits",
        };
        assert!(err.to_string().contains("<weight> no es válido («70000»)"));
    }
}
