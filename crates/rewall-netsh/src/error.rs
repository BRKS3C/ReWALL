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
    /// Más nodos (elementos, textos…) que [`crate::scan::MAX_NODES`]: una copia real de
    /// [`crate::MAX_STATE_BYTES`] tiene menos, y construir el árbol gastaría memoria sin límite.
    #[error(
        "el XML tiene más de {max} nodos (elementos y textos), muchos más de los que escribe \
         netsh wfp: no se lee"
    )]
    TooManyNodes { max: u32 },

    /// Una declaración `xmlns`: netsh no escribe espacios de nombres, y a roxmltree le cuestan
    /// un tiempo cuadrático por etiqueta ([`crate::scan`]).
    #[error(
        "línea {line}: el XML declara espacios de nombres (xmlns), que netsh wfp no escribe: \
         se rechaza"
    )]
    Namespace { line: usize },

    /// Una etiqueta con más de [`crate::scan::MAX_ATTRIBUTES`] atributos: netsh escribe como
    /// mucho uno, y a roxmltree le cuestan un tiempo cuadrático.
    #[error(
        "línea {line}: una etiqueta tiene más de {max} atributos, y netsh wfp escribe como mucho \
         uno: se rechaza"
    )]
    TooManyAttributes { line: usize, max: usize },

    /// Más signos `=` que [`crate::scan::MAX_EQUALS_SIGNS`]: roxmltree reserva memoria para un
    /// atributo por cada uno, y netsh escribe muchos menos.
    #[error(
        "el XML tiene más de {max} signos «=», muchos más de los que escribe netsh wfp: no se lee"
    )]
    TooManyEqualsSigns { max: usize },

    #[error("el XML no es UTF-8 válido (byte {offset}); netsh wfp escribe UTF-8")]
    NotUtf8 { offset: usize },

    #[error("no hay ningún elemento raíz")]
    NoRoot,

    /// Una DTD puede declarar entidades que crecen sin límite, y netsh no la escribe nunca.
    #[error("el XML trae una DTD (<!DOCTYPE …>), que netsh wfp no escribe: se rechaza")]
    Dtd,

    #[error("falta el cierre </{root}> del elemento raíz (¿copia cortada?)")]
    UnclosedRoot { root: String },

    /// El texto del error de `roxmltree`, con los nombres del archivo que trae recortados
    /// ([`xml_message`]).
    #[error("XML mal formado: {0}")]
    Xml(String),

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
    shorten_to(text, MAX_VALUE_CHARS)
}

/// `text` recortado a `max` caracteres, con `…` si se ha cortado.
fn shorten_to(text: &str, max: usize) -> String {
    let mut chars = text.chars();
    let short: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        format!("{short}…")
    } else {
        short
    }
}

/// Longitud máxima del texto de un [`NetshError::Xml`]: el mensaje de `roxmltree` con dos
/// nombres ya recortados ([`MAX_VALUE_CHARS`] cada uno) cabe de sobra.
const MAX_XML_MESSAGE_CHARS: usize = 256;

/// El texto de un error de `roxmltree` para un [`NetshError::Xml`].
///
/// Algunas variantes llevan nombres del archivo enteros (de etiquetas, prefijos, atributos o
/// entidades), que pueden ocupar cientos de MB: se recortan con [`shorten`] antes de escribir
/// el mensaje (I5 en `THREAT-MODEL.md`). Por si una versión nueva de `roxmltree` trae otra
/// variante con texto, el mensaje entero también tiene tope.
pub(crate) fn xml_message(error: roxmltree::Error) -> String {
    use roxmltree::Error as E;
    let error = match error {
        E::DuplicatedNamespace(name, pos) => E::DuplicatedNamespace(shorten(&name), pos),
        E::UnknownNamespace(name, pos) => E::UnknownNamespace(shorten(&name), pos),
        E::UnexpectedCloseTag(expected, actual, pos) => {
            E::UnexpectedCloseTag(shorten(&expected), shorten(&actual), pos)
        }
        E::UnknownEntityReference(name, pos) => E::UnknownEntityReference(shorten(&name), pos),
        E::DuplicatedAttribute(name, pos) => E::DuplicatedAttribute(shorten(&name), pos),
        E::EntityResolver(pos, message) => E::EntityResolver(pos, shorten(&message)),
        other => other,
    };
    shorten_to(&error.to_string(), MAX_XML_MESSAGE_CHARS)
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
