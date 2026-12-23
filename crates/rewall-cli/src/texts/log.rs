//! Lo que dice `rewall log`.

use rewall_model::{Lang, tr};

pub(crate) fn needs_service(lang: Lang) -> &'static str {
    lang.pick(
        "log necesita el servicio de ReWALL en marcha, y no lo está. Para el desarrollo se instala \
         con rewall service install, como administrador.",
        "log needs the ReWALL service to be running, and it is not. For development it is \
         installed with rewall service install, as administrator.",
    )
}

pub(crate) fn unreadable(lang: Lang, reason: &str) -> String {
    tr!(
        lang,
        "no se pudo leer el historial del servicio de ReWALL: {reason}",
        "could not read the history of the ReWALL service: {reason}"
    )
}

pub(crate) fn summary(lang: Lang, blocks: usize, program: Option<&str>) -> String {
    let who = match program {
        Some(program) => tr!(lang, " de {program}", " of {program}"),
        None => String::new(),
    };
    match blocks {
        0 => tr!(
            lang,
            "El servicio de ReWALL no tiene ningún bloqueo{who} en su historial.",
            "The ReWALL service has no block{who} in its history."
        ),
        1 => tr!(
            lang,
            "Historial del servicio de ReWALL: 1 bloqueo{who}.",
            "History of the ReWALL service: 1 block{who}."
        ),
        _ => tr!(
            lang,
            "Historial del servicio de ReWALL: {blocks} bloqueos{who}, del más reciente al más \
             antiguo.",
            "History of the ReWALL service: {blocks} blocks{who}, newest first."
        ),
    }
}

pub(crate) fn muted(lang: Lang) -> &'static str {
    lang.pick("silenciado", "muted")
}

pub(crate) fn blocked_by(lang: Lang, filter: &str, provider: Option<&str>) -> String {
    match provider {
        Some(provider) => tr!(
            lang,
            "Lo bloquea: «{filter}», de «{provider}»",
            "Blocked by: “{filter}”, from “{provider}”"
        ),
        None => tr!(lang, "Lo bloquea: «{filter}»", "Blocked by: “{filter}”"),
    }
}

pub(crate) fn skipped(lang: Lang, skipped: u64) -> String {
    tr!(
        lang,
        "Bloqueos que no caben en un mensaje y no se enseñan: {skipped}.",
        "Blocks that do not fit in a message and are not shown: {skipped}."
    )
}

pub(crate) fn ask_why(lang: Lang) -> &'static str {
    lang.pick(
        "Para saber por qué y qué hacer: rewall why <programa>.",
        "To find out why and what to do: rewall why <program>.",
    )
}
