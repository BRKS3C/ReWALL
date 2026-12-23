//! Lo que se dice al preguntar al servicio.

use rewall_model::{Lang, tr};

pub(crate) fn unexpected(lang: Lang) -> &'static str {
    lang.pick(
        "ha contestado otra cosa de la que se le preguntó",
        "it answered something other than what it was asked",
    )
}

/// Detrás de `rewall: `, cuando se sigue sin él.
pub(crate) fn without(lang: Lang, reason: &str) -> String {
    tr!(
        lang,
        "el servicio de ReWALL no ha contestado ({reason}); se hace sin él.",
        "the ReWALL service did not answer ({reason}); carrying on without it."
    )
}

/// Nota de un diagnóstico que no ha hecho este proceso.
pub(crate) fn answered(lang: Lang) -> &'static str {
    lang.pick(
        "Lo ha analizado el servicio de ReWALL.",
        "It was analyzed by the ReWALL service.",
    )
}

pub(crate) fn blocks_in_history(lang: Lang, drops: u64, program: &str) -> String {
    tr!(
        lang,
        "Descartes suyos en el historial del servicio: {drops}. Para verlos: rewall log {program}",
        "Its drops in the history of the service: {drops}. To see them: rewall log {program}"
    )
}

pub(crate) fn not_found(lang: Lang, name: &str) -> String {
    tr!(
        lang,
        "no se encontró ningún programa que se llame {name}: no está en el PATH ni en App Paths, ni \
         en el historial del servicio de ReWALL. Pasa su ruta: rewall why <ruta>",
        "no program called {name} was found: it is not in the PATH or in App Paths, or in the \
         history of the ReWALL service. Give its path: rewall why <path>"
    )
}

pub(crate) fn bad_path(lang: Lang) -> &'static str {
    lang.pick(
        "esa ruta no sirve: está vacía, lleva caracteres de control o es demasiado larga",
        "that path is not valid: it is empty, has control characters or is too long",
    )
}

pub(crate) fn history_summary(
    lang: Lang,
    blocks: usize,
    drops: u64,
    program: Option<&str>,
) -> String {
    let who = match program {
        Some(program) => tr!(lang, " de {program}", " of {program}"),
        None => String::new(),
    };
    tr!(
        lang,
        "Historial del servicio de ReWALL: bloqueos{who}, {blocks}; descartes, {drops}.",
        "History of the ReWALL service: blocks{who}, {blocks}; drops, {drops}."
    )
}

pub(crate) fn nothing_in_history(lang: Lang, program: Option<&str>) -> String {
    let who = match program {
        Some(program) => tr!(lang, " de {program}", " of {program}"),
        None => String::new(),
    };
    tr!(
        lang,
        "Ningún bloqueo{who} que explicar en el historial.",
        "No block{who} to explain in the history."
    )
}

pub(crate) fn history_is_kept(lang: Lang) -> &'static str {
    lang.pick(
        "El historial guarda los bloqueos de salida que ha explicado el servicio mientras estaba en \
         marcha, sin el ruido y de los últimos 30 días como mucho.",
        "The history keeps the outbound blocks the service has explained while it was running, \
         without the noise and from the last 30 days at most.",
    )
}
