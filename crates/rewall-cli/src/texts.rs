//! Los textos propios de la CLI, **todos aquí** y con sus dos idiomas juntos (R42, D9), como los del
//! diagnóstico en `rewall-diag/src/texts/`. El resto del crate decide qué se dice; aquí se redacta
//! en el idioma que da el sistema ([`crate::System::lang`]).
//!
//! - `help`: la ayuda y los mensajes de varias líneas.
//! - `log`: lo que dice `rewall log`.
//! - `service_client`: lo que se dice al preguntar al servicio.
//! - `service`: lo que dice `rewall service`.
//! - `usage`: los errores de uso.
//! - `why`: lo que `rewall why` añade al diagnóstico.

use std::path::Path;

use rewall_model::{Lang, WfpReason, tr};

use crate::copy_name;

pub(crate) mod help;
pub(crate) mod log;
pub(crate) mod service;
pub(crate) mod service_client;
pub(crate) mod usage;
pub(crate) mod why;

/// Lo que se lee de WFP, para decir qué no se pudo leer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WfpPart {
    /// Los proveedores, las subcapas y los filtros.
    State,
    /// El registro de eventos.
    Log,
    /// La suscripción a los eventos.
    Events,
}

pub(crate) fn wfp_unreadable(lang: Lang, part: WfpPart, reason: &WfpReason) -> String {
    let reason = reason.text(lang);
    match part {
        WfpPart::State => tr!(
            lang,
            "no se pudo leer el estado de WFP: {reason}",
            "could not read the WFP state: {reason}"
        ),
        WfpPart::Log => tr!(
            lang,
            "no se pudo leer el registro de eventos de WFP: {reason}",
            "could not read the WFP event log: {reason}"
        ),
        WfpPart::Events => tr!(
            lang,
            "no se pudo leer los eventos de WFP: {reason}",
            "could not read the WFP events: {reason}"
        ),
    }
}

/// `reason` ya va en ese idioma: puede ser de la ruta, del archivo o de lo que lleva dentro.
pub(crate) fn copy_unreadable(lang: Lang, path: &Path, reason: &str) -> String {
    let name = copy_name(path);
    tr!(
        lang,
        "no se pudo leer la copia de netsh ({name}): {reason}",
        "could not read the netsh copy ({name}): {reason}"
    )
}

pub(crate) fn json_failed(lang: Lang, error: &serde_json::Error) -> String {
    tr!(
        lang,
        "no se pudo escribir el JSON: {error}",
        "could not write the JSON: {error}"
    )
}
