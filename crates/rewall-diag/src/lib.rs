//! Motor de diagnóstico de ReWALL: explica por qué un programa no tiene red y quién es el dueño
//! del filtro que lo bloquea (`PLANS.md`, "Especificación del diagnóstico"). Rust puro: pregunta
//! al sistema solo a través de [`rewall_model::SystemProbe`].
//!
//! - [`explain_event`]: explica un evento de descarte (pasos 1–8 y 10 del plan) y devuelve un
//!   [`Diagnosis`].
//! - [`render_text`] lo pinta en español para el usuario y [`render_json`], como JSON para los
//!   tests y el servicio.
//!
//! El simulador de arbitraje ("por qué otros programas sí" y la consulta sin evento) llega en el
//! prompt 08, y el dueño completo (desinstalaciones y proveedores conocidos), en el 09.

#![forbid(unsafe_code)]

mod diagnosis;
mod explain;
mod owner;
mod render;

pub use diagnosis::{
    Action, Arbitration, BlockStrength, Case, Connection, Diagnosis, Evidence, FilterSummary,
    InstallState, LayerSummary, OwnerCategory, OwnerStatus, Program, ProviderSummary,
    RewallPosition, SubLayerSummary, Verdict,
};
pub use explain::explain_event;
pub use render::{render_json, render_text};

#[cfg(test)]
mod tests;
