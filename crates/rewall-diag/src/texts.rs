//! Los textos del diagnóstico que ve el usuario, **todos aquí** y con sus dos idiomas juntos
//! (R42, D9). El resto del crate da datos ([`crate::Diagnosis`]), y `render.rs` y `json.rs` eligen
//! qué se dice y cómo se coloca.
//!
//! Para añadir un texto: una función que recibe el idioma y los valores, con [`Lang::pick`] si es
//! fijo o [`tr!`] si lleva valores. Sin una de las dos traducciones no compila. Los plurales y las
//! listas ("a, b y c") son distintos en cada idioma: se hacen aquí, no fuera.
//!
//! - `summary`: lo que se lee primero (titular, filas y "Qué se puede hacer").
//! - `details`: la sección "Detalles".
//! - `notes`: las notas.
//! - `owner`: el dueño del filtro, su nombre y las pruebas de si sigue instalado.
//!
//! Los textos de `rewall status` siguen en `status.rs`, solo en español, hasta el prompt 19.

use rewall_model::{Lang, tr};

pub(crate) mod details;
pub(crate) mod notes;
pub(crate) mod owner;
pub(crate) mod summary;

/// La etiqueta de una fila. Caben 12 caracteres.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Label {
    Program,
    Connection,
    Result,
    AllowedBy,
    DecidedBy,
    BlockedBy,
    WhyItWins,
    Others,
    Exceptions,
    Rewall,
    Layer,
    Filter,
    SubLayer,
    Provider,
    Owner,
    Evidence,
    Heavier,
}

impl Label {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 17] = [
        Self::Program,
        Self::Connection,
        Self::Result,
        Self::AllowedBy,
        Self::DecidedBy,
        Self::BlockedBy,
        Self::WhyItWins,
        Self::Others,
        Self::Exceptions,
        Self::Rewall,
        Self::Layer,
        Self::Filter,
        Self::SubLayer,
        Self::Provider,
        Self::Owner,
        Self::Evidence,
        Self::Heavier,
    ];

    pub(crate) fn text(self, lang: Lang) -> &'static str {
        match self {
            Self::Program => lang.pick("Programa", "Program"),
            Self::Connection => lang.pick("Conexión", "Connection"),
            Self::Result => lang.pick("Resultado", "Result"),
            Self::AllowedBy => lang.pick("Lo permite", "Allowed by"),
            Self::DecidedBy => lang.pick("Lo decide", "Decided by"),
            Self::BlockedBy => lang.pick("Lo bloquea", "Blocked by"),
            Self::WhyItWins => lang.pick("Por qué gana", "Why it wins"),
            Self::Others => lang.pick("Otros sí", "Others"),
            Self::Exceptions => lang.pick("Excepciones", "Exceptions"),
            Self::Rewall => "ReWALL",
            Self::Layer => lang.pick("Capa", "Layer"),
            Self::Filter => lang.pick("Filtro", "Filter"),
            Self::SubLayer => lang.pick("Subcapa", "Sublayer"),
            Self::Provider => lang.pick("Proveedor", "Provider"),
            Self::Owner => lang.pick("Dueño", "Owner"),
            Self::Evidence => lang.pick("Pruebas", "Evidence"),
            Self::Heavier => lang.pick("Más peso", "Heavier"),
        }
    }
}

/// "a", "a y b", "a, b y c".
pub(crate) fn join(lang: Lang, items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => {
            let rest = rest.join(", ");
            tr!(lang, "{rest} y {last}", "{rest} and {last}")
        }
    }
}

/// `0xFFFE`.
pub(crate) fn weight(weight: u16) -> String {
    format!("{weight:#06X}")
}

pub(crate) fn filters(lang: Lang, n: usize) -> String {
    match n {
        1 => lang.pick("1 filtro", "1 filter").to_owned(),
        _ => tr!(lang, "{n} filtros", "{n} filters"),
    }
}

pub(crate) fn sublayers(lang: Lang, n: usize) -> String {
    match n {
        1 => lang.pick("1 subcapa", "1 sublayer").to_owned(),
        _ => tr!(lang, "{n} subcapas", "{n} sublayers"),
    }
}
