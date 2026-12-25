//! Errores del lector, con el contexto del elemento que falló. Son datos, y se redactan al
//! enseñarlos, en el idioma de quien lo lee ([`NetshError::text`], R42).

use std::fmt;
use std::path::PathBuf;

use rewall_model::{Lang, tr};

/// Error al leer una copia de `netsh wfp show state`.
///
/// Los que salen de un elemento concreto dicen cuál es y en qué línea está (`context`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NetshError {
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Más grande que [`crate::MAX_STATE_BYTES`]: no se lee, para no gastar memoria sin límite.
    TooLarge {
        size: u64,
        max: u64,
    },

    /// Más nodos (elementos, textos…) que [`crate::scan::MAX_NODES`]: una copia real de
    /// [`crate::MAX_STATE_BYTES`] tiene menos, y construir el árbol gastaría memoria sin límite.
    TooManyNodes {
        max: u32,
    },

    /// Una declaración `xmlns`: netsh no escribe espacios de nombres, y a roxmltree le cuestan
    /// un tiempo cuadrático por etiqueta ([`crate::scan`]).
    Namespace {
        line: usize,
    },

    /// Una etiqueta con más de [`crate::scan::MAX_ATTRIBUTES`] atributos: netsh escribe como
    /// mucho uno, y a roxmltree le cuestan un tiempo cuadrático.
    TooManyAttributes {
        line: usize,
        max: usize,
    },

    /// Más signos `=` que [`crate::scan::MAX_EQUALS_SIGNS`]: roxmltree reserva memoria para un
    /// atributo por cada uno, y netsh escribe muchos menos.
    TooManyEqualsSigns {
        max: usize,
    },

    /// Más tramos CDATA que [`crate::scan::MAX_CDATA_SECTIONS`]: netsh no escribe ninguno, y a
    /// roxmltree juntar muchos seguidos le cuesta un tiempo cuadrático.
    TooManyCdataSections {
        max: usize,
    },

    /// Más niveles de elementos anidados que [`crate::scan::MAX_DEPTH`]: `roxmltree` recorre los
    /// hijos por recursión, y netsh anida muchos menos.
    TooDeep {
        line: usize,
        max: usize,
    },

    /// Una clave (capa, subcapa, proveedor, campo o callout) de más de
    /// [`crate::reader::MAX_KEY_BYTES`] bytes: netsh escribe un GUID o el nombre de una constante.
    KeyTooLong {
        line: u32,
        max: usize,
    },

    /// `netsh wfp` escribe UTF-8 (con o sin BOM); cualquier otra cosa se rechaza.
    NotUtf8 {
        offset: usize,
    },

    NoRoot,

    /// Una DTD puede declarar entidades que crecen sin límite, y netsh no la escribe nunca.
    Dtd,

    /// Falta el cierre del elemento raíz.
    UnclosedRoot {
        root: String,
    },

    /// XML mal formado.
    Xml(XmlError),

    WrongRoot {
        found: String,
    },

    /// Falta un elemento obligatorio, o está vacío.
    Missing {
        context: Place,
        element: &'static str,
    },

    /// Un número que no lo es o que no cabe en sus `bits`.
    Invalid {
        context: Place,
        element: &'static str,
        /// El texto que llegó, recortado a unos pocos caracteres.
        value: String,
        bits: u32,
    },
}

impl NetshError {
    /// El error para el usuario, sin mayúscula ni punto final.
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::Io { path, source } => {
                let path = path.display();
                tr!(
                    lang,
                    "no se pudo leer «{path}»: {source}",
                    "could not read “{path}”: {source}"
                )
            }
            Self::TooLarge { size, max } => tr!(
                lang,
                "el XML ocupa {size} bytes y el máximo es {max}",
                "the XML takes up {size} bytes and the maximum is {max}"
            ),
            Self::TooManyNodes { max } => tr!(
                lang,
                "el XML tiene más de {max} nodos (elementos y textos), muchos más de los que \
                 escribe netsh wfp: no se lee",
                "the XML has more than {max} nodes (elements and texts), many more than netsh wfp \
                 writes: it is not read"
            ),
            Self::Namespace { line } => tr!(
                lang,
                "línea {line}: el XML declara espacios de nombres (xmlns), que netsh wfp no \
                 escribe: se rechaza",
                "line {line}: the XML declares namespaces (xmlns), which netsh wfp does not write: \
                 it is rejected"
            ),
            Self::TooManyAttributes { line, max } => tr!(
                lang,
                "línea {line}: una etiqueta tiene más de {max} atributos, y netsh wfp escribe como \
                 mucho uno: se rechaza",
                "line {line}: a tag has more than {max} attributes, and netsh wfp writes one at \
                 most: it is rejected"
            ),
            Self::TooManyEqualsSigns { max } => tr!(
                lang,
                "el XML tiene más de {max} signos «=», muchos más de los que escribe netsh wfp: no \
                 se lee",
                "the XML has more than {max} “=” signs, many more than netsh wfp writes: it is not \
                 read"
            ),
            Self::TooManyCdataSections { max } => tr!(
                lang,
                "el XML tiene más de {max} tramos CDATA, y netsh wfp no escribe ninguno: se \
                 rechaza",
                "the XML has more than {max} CDATA sections, and netsh wfp writes none: it is \
                 rejected"
            ),
            Self::TooDeep { line, max } => tr!(
                lang,
                "línea {line}: el XML anida más de {max} niveles, muchos más de los que escribe \
                 netsh wfp: se rechaza",
                "line {line}: the XML nests more than {max} levels, many more than netsh wfp \
                 writes: it is rejected"
            ),
            Self::KeyTooLong { line, max } => tr!(
                lang,
                "línea {line}: una clave tiene más de {max} bytes, y netsh wfp escribe un GUID o \
                 el nombre de una constante: se rechaza",
                "line {line}: a key is longer than {max} bytes, and netsh wfp writes a GUID or the \
                 name of a constant: it is rejected"
            ),
            Self::NotUtf8 { offset } => tr!(
                lang,
                "el XML no es UTF-8 válido (byte {offset}); netsh wfp escribe UTF-8",
                "the XML is not valid UTF-8 (byte {offset}); netsh wfp writes UTF-8"
            ),
            Self::NoRoot => lang
                .pick("no hay ningún elemento raíz", "there is no root element")
                .to_owned(),
            Self::Dtd => lang
                .pick(
                    "el XML trae una DTD (<!DOCTYPE …>), que netsh wfp no escribe: se rechaza",
                    "the XML has a DTD (<!DOCTYPE …>), which netsh wfp does not write: it is \
                     rejected",
                )
                .to_owned(),
            Self::UnclosedRoot { root } => tr!(
                lang,
                "falta el cierre </{root}> del elemento raíz (¿copia cortada?)",
                "the closing </{root}> of the root element is missing (is the copy cut short?)"
            ),
            Self::Xml(error) => {
                let error = error.text(lang);
                tr!(lang, "XML mal formado: {error}", "malformed XML: {error}")
            }
            Self::WrongRoot { found } => tr!(
                lang,
                "la raíz es <{found}> y no <wfpstate>: no es una copia de `netsh wfp show state`",
                "the root is <{found}> and not <wfpstate>: it is not a copy from `netsh wfp show \
                 state`"
            ),
            Self::Missing { context, element } => {
                let context = context.text(lang);
                tr!(
                    lang,
                    "{context}: falta <{element}>",
                    "{context}: <{element}> is missing"
                )
            }
            Self::Invalid {
                context,
                element,
                value,
                bits,
            } => {
                let context = context.text(lang);
                tr!(
                    lang,
                    "{context}: <{element}> no es válido («{value}»): no es un número de {bits} \
                     bits",
                    "{context}: <{element}> is not valid (“{value}”): it is not a {bits}-bit number"
                )
            }
        }
    }
}

/// En español, para los tests y el desarrollo; al usuario se le enseña [`NetshError::text`].
impl fmt::Display for NetshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

/// El elemento que se estaba leyendo, con la línea en la que empieza. Los nombres del archivo van
/// recortados ([`shorten`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    Provider {
        line: u32,
    },
    SubLayer {
        key: Option<String>,
        line: u32,
    },
    Layer {
        key: Option<String>,
        line: u32,
    },
    Filter {
        id: Option<u64>,
        line: u32,
    },
    /// Una condición de un filtro.
    Condition {
        filter: Box<Self>,
        line: u32,
    },
}

impl Place {
    /// `filtro 90255 (línea 54117)`
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::Provider { line } => {
                tr!(lang, "proveedor (línea {line})", "provider (line {line})")
            }
            Self::SubLayer { key: None, line } => {
                tr!(lang, "subcapa (línea {line})", "sublayer (line {line})")
            }
            Self::SubLayer {
                key: Some(key),
                line,
            } => tr!(
                lang,
                "subcapa {key} (línea {line})",
                "sublayer {key} (line {line})"
            ),
            Self::Layer { key: None, line } => {
                tr!(lang, "capa (línea {line})", "layer (line {line})")
            }
            Self::Layer {
                key: Some(key),
                line,
            } => tr!(
                lang,
                "capa {key} (línea {line})",
                "layer {key} (line {line})"
            ),
            Self::Filter { id: None, line } => {
                tr!(lang, "filtro (línea {line})", "filter (line {line})")
            }
            Self::Filter { id: Some(id), line } => tr!(
                lang,
                "filtro {id} (línea {line})",
                "filter {id} (line {line})"
            ),
            Self::Condition { filter, line } => {
                let filter = filter.text(lang);
                tr!(
                    lang,
                    "{filter}, condición de la línea {line}",
                    "{filter}, condition on line {line}"
                )
            }
        }
    }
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

/// Longitud máxima del texto de un [`XmlError`]: el mensaje con dos nombres ya recortados
/// ([`MAX_VALUE_CHARS`] cada uno) cabe de sobra.
const MAX_XML_MESSAGE_CHARS: usize = 256;

/// Por qué el XML está mal formado: el error de `roxmltree`, con los nombres del archivo que trae
/// recortados.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError(roxmltree::Error);

impl XmlError {
    /// Algunas variantes llevan nombres del archivo enteros (de etiquetas, prefijos, atributos o
    /// entidades), que pueden ocupar cientos de MB: se recortan con [`shorten`] (I5 en
    /// `THREAT-MODEL.md`).
    pub(crate) fn new(error: roxmltree::Error) -> Self {
        use roxmltree::Error as E;
        Self(match error {
            E::DuplicatedNamespace(name, pos) => E::DuplicatedNamespace(shorten(&name), pos),
            E::UnknownNamespace(name, pos) => E::UnknownNamespace(shorten(&name), pos),
            E::UnexpectedCloseTag(expected, actual, pos) => {
                E::UnexpectedCloseTag(shorten(&expected), shorten(&actual), pos)
            }
            E::UnknownEntityReference(name, pos) => E::UnknownEntityReference(shorten(&name), pos),
            E::DuplicatedAttribute(name, pos) => E::DuplicatedAttribute(shorten(&name), pos),
            E::EntityResolver(pos, message) => E::EntityResolver(pos, shorten(&message)),
            other => other,
        })
    }

    /// Qué está mal y dónde: `se esperaba </a> y no </b> (línea 3, columna 7)`. Por si una versión
    /// nueva de `roxmltree` trae otro texto en alguna variante, el mensaje entero también tiene
    /// tope.
    pub fn text(&self, lang: Lang) -> String {
        let (what, pos) = self.what(lang);
        let text = match pos {
            Some(roxmltree::TextPos { row, col }) => tr!(
                lang,
                "{what} (línea {row}, columna {col})",
                "{what} (line {row}, column {col})"
            ),
            None => what,
        };
        shorten_to(&text, MAX_XML_MESSAGE_CHARS)
    }

    /// Sin rama para «los demás»: con una variante nueva, no compila hasta que se redacte.
    fn what(&self, lang: Lang) -> (String, Option<roxmltree::TextPos>) {
        use roxmltree::Error as E;
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match &self.0 {
            E::InvalidXmlPrefixUri(pos)
            | E::UnexpectedXmlUri(pos)
            | E::UnexpectedXmlnsUri(pos)
            | E::InvalidElementNamePrefix(pos) => (
                fixed(
                    "hay un espacio de nombres reservado mal usado",
                    "a reserved namespace is misused",
                ),
                Some(*pos),
            ),
            E::DuplicatedNamespace(name, pos) => (
                tr!(
                    lang,
                    "el espacio de nombres «{name}» está repetido",
                    "the namespace “{name}” is repeated"
                ),
                Some(*pos),
            ),
            E::UnknownNamespace(name, pos) => (
                tr!(
                    lang,
                    "no se conoce el prefijo «{name}»",
                    "the prefix “{name}” is not known"
                ),
                Some(*pos),
            ),
            E::UnexpectedCloseTag(expected, actual, pos) => (
                tr!(
                    lang,
                    "se esperaba </{expected}> y no </{actual}>",
                    "expected </{expected}> and not </{actual}>"
                ),
                Some(*pos),
            ),
            E::UnexpectedEntityCloseTag(pos) => (
                fixed("sobra una etiqueta de cierre", "unexpected closing tag"),
                Some(*pos),
            ),
            E::UnknownEntityReference(name, pos) => (
                tr!(
                    lang,
                    "no se conoce la entidad «{name}»",
                    "the entity “{name}” is not known"
                ),
                Some(*pos),
            ),
            E::MalformedEntityReference(pos) => (
                fixed("hay una entidad mal escrita", "malformed entity"),
                Some(*pos),
            ),
            E::EntityReferenceLoop(pos) => (
                fixed(
                    "hay entidades que se citan unas a otras sin fin",
                    "there are entities that refer to each other endlessly",
                ),
                Some(*pos),
            ),
            E::InvalidAttributeValue(pos) => (
                fixed(
                    "hay un «<» dentro del valor de un atributo",
                    "there is a “<” inside the value of an attribute",
                ),
                Some(*pos),
            ),
            E::DuplicatedAttribute(name, pos) => (
                tr!(
                    lang,
                    "el atributo «{name}» está repetido",
                    "the attribute “{name}” is repeated"
                ),
                Some(*pos),
            ),
            E::NoRootNode => (
                fixed("no hay ningún elemento raíz", "there is no root element"),
                None,
            ),
            E::UnclosedRootNode => (
                fixed(
                    "falta el cierre del elemento raíz",
                    "the root element is not closed",
                ),
                None,
            ),
            E::UnexpectedDeclaration(pos) => (
                fixed(
                    "hay una declaración XML donde no puede ir",
                    "there is an XML declaration where it cannot be",
                ),
                Some(*pos),
            ),
            E::DtdDetected => (fixed("trae una DTD", "it has a DTD"), None),
            E::NodesLimitReached => (
                fixed("tiene demasiados nodos", "it has too many nodes"),
                None,
            ),
            E::AttributesLimitReached => (
                fixed("tiene demasiados atributos", "it has too many attributes"),
                None,
            ),
            E::NamespacesLimitReached => (
                fixed(
                    "tiene demasiados espacios de nombres",
                    "it has too many namespaces",
                ),
                None,
            ),
            E::InvalidName(pos) => (
                fixed("hay un nombre no válido", "there is an invalid name"),
                Some(*pos),
            ),
            E::NonXmlChar(c, pos) => {
                let code = u32::from(*c);
                (
                    tr!(
                        lang,
                        "hay un carácter que no puede ir en un XML (U+{code:04X})",
                        "there is a character that cannot be in an XML (U+{code:04X})"
                    ),
                    Some(*pos),
                )
            }
            E::InvalidChar(expected, actual, pos) => {
                let (expected, actual) = (char::from(*expected), char::from(*actual));
                (
                    tr!(
                        lang,
                        "se esperaba «{expected}» y no «{actual}»",
                        "expected “{expected}” and not “{actual}”"
                    ),
                    Some(*pos),
                )
            }
            E::InvalidChar2(_, actual, pos) => {
                let actual = char::from(*actual);
                (
                    tr!(lang, "no se esperaba «{actual}»", "unexpected “{actual}”"),
                    Some(*pos),
                )
            }
            E::InvalidString(expected, pos) => (
                tr!(lang, "se esperaba «{expected}»", "expected “{expected}”"),
                Some(*pos),
            ),
            E::InvalidExternalID(pos) => (
                fixed(
                    "hay un identificador externo no válido",
                    "there is an invalid external identifier",
                ),
                Some(*pos),
            ),
            E::EntityResolver(pos, message) => (
                tr!(
                    lang,
                    "no se pudo resolver una entidad: {message}",
                    "an entity could not be resolved: {message}"
                ),
                Some(*pos),
            ),
            E::InvalidComment(pos) => (
                fixed(
                    "hay un comentario con «--» dentro",
                    "there is a comment with “--” inside",
                ),
                Some(*pos),
            ),
            E::InvalidCharacterData(pos) => (
                fixed(
                    "hay un «]]>» suelto en un texto",
                    "there is a stray “]]>” in a text",
                ),
                Some(*pos),
            ),
            E::UnknownToken(pos) => (
                fixed(
                    "hay algo que no es XML",
                    "there is something that is not XML",
                ),
                Some(*pos),
            ),
            E::UnexpectedEndOfStream => (
                fixed(
                    "se acaba antes de tiempo (¿copia cortada?)",
                    "it ends too soon (is the copy cut short?)",
                ),
                None,
            ),
        }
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
            context: Place::Filter { id: None, line: 12 },
            element: "filterId",
        };
        assert_eq!(err.to_string(), "filtro (línea 12): falta <filterId>");
        assert_eq!(
            err.text(Lang::En),
            "filter (line 12): <filterId> is missing"
        );
        let err = NetshError::Invalid {
            context: Place::SubLayer {
                key: Some("{af715b16-1777-40d4-a7ca-3ed388fa5201}".into()),
                line: 3,
            },
            element: "weight",
            value: "70000".into(),
            bits: 16,
        };
        assert!(err.to_string().contains("<weight> no es válido («70000»)"));
        assert_eq!(
            err.text(Lang::En),
            "sublayer {af715b16-1777-40d4-a7ca-3ed388fa5201} (line 3): <weight> is not valid \
             (“70000”): it is not a 16-bit number"
        );
    }

    /// Un XML mal formado se explica en los dos idiomas, con la línea y la columna.
    #[test]
    fn malformed_xml_is_explained_in_both_languages() {
        let error = |xml: &str| match crate::parse_state_str(xml) {
            Err(e @ NetshError::Xml(_)) => (e.text(Lang::Es), e.text(Lang::En)),
            other => panic!("{xml}: {other:?}"),
        };
        for (xml, es, en) in [
            (
                "<wfpstate>\n<a></b></wfpstate>",
                "XML mal formado: se esperaba </a> y no </b> (línea 2, columna 4)",
                "malformed XML: expected </a> and not </b> (line 2, column 4)",
            ),
            (
                "<wfpstate>&x;</wfpstate>",
                "XML mal formado: no se conoce la entidad «x» (línea 1, columna 11)",
                "malformed XML: the entity “x” is not known (line 1, column 11)",
            ),
            (
                "<wfpstate>\n\n<a b='1' b='2'/></wfpstate>",
                "XML mal formado: el atributo «b» está repetido (línea 3, columna 10)",
                "malformed XML: the attribute “b” is repeated (line 3, column 10)",
            ),
        ] {
            assert_eq!(error(xml), (es.to_owned(), en.to_owned()));
        }
    }
}
