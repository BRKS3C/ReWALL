//! Lo que se le pregunta al servicio de ReWALL, si está en marcha.

use rewall_ipc::{BlockEntry, PageLimit, QueryRequest, Response};
use rewall_model::Lang;

use crate::system::{ServiceError, System};
use crate::texts::service_client as texts;

/// Más que de sobra para todo el historial, y que un servicio que no acabara nunca no cuelgue `rewall`.
const MAX_PAGES: usize = 64;

/// Lo que ha dado el servicio.
pub(crate) enum Asked<T> {
    Got(T),
    /// No está en marcha: se hace como siempre.
    NotRunning,
    /// Está y no ha contestado; el motivo, en el idioma del usuario.
    Failed(String),
}

pub(crate) fn ask(sys: &dyn System, query: &QueryRequest, lang: Lang) -> Asked<Response> {
    match sys.ask_service(query) {
        Ok(Response::Refused(refusal)) => Asked::Failed(refusal.text(lang)),
        Ok(response) => Asked::Got(response),
        Err(ServiceError::NotRunning) => Asked::NotRunning,
        Err(ServiceError::Failed(reason)) => Asked::Failed(reason),
    }
}

/// El historial que este usuario puede ver, del bloqueo más nuevo al más antiguo.
#[derive(Default)]
pub(crate) struct Log {
    pub(crate) entries: Vec<BlockEntry>,
    /// Los que no han cabido en ninguna página.
    pub(crate) skipped: u64,
}

pub(crate) fn history(sys: &dyn System, lang: Lang) -> Asked<Log> {
    let mut log = Log::default();
    let mut from = None;
    for _ in 0..MAX_PAGES {
        let query = QueryRequest::History {
            from,
            limit: PageLimit::MAX,
        };
        let page = match ask(sys, &query, lang) {
            Asked::Got(Response::History(page)) => page,
            Asked::Got(_) => return Asked::Failed(texts::unexpected(lang).to_owned()),
            Asked::NotRunning => return Asked::NotRunning,
            Asked::Failed(reason) => return Asked::Failed(reason),
        };
        log.entries.extend(page.entries);
        log.skipped = log.skipped.saturating_add(u64::from(page.skipped));
        // Cada página empieza más abajo que la anterior: si no, se acabó.
        match page.next {
            Some(next) if from.is_none_or(|from| next < from) => from = Some(next),
            _ => break,
        }
    }
    Asked::Got(log)
}
