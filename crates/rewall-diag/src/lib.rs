//! Motor de diagnóstico de ReWALL: explica por qué un programa no tiene red y quién es el dueño
//! del filtro que lo bloquea (`PLANS.md`, "Especificación del diagnóstico"). Rust puro: pregunta
//! al sistema solo a través de [`rewall_model::SystemProbe`].
//!
//! - [`explain_event`]: explica un evento de descarte (pasos 1–10 del plan) y devuelve un
//!   [`Diagnosis`].
//! - [`explain_program`]: explica un programa sin evento ([`Query`]) con el simulador de
//!   arbitraje ([`simulate_layer`]), que evalúa las condiciones con lógica de tres valores
//!   ([`eval_filter`], [`Truth`]).
//! - [`render_text`] lo pinta en español para el usuario y [`render_json`], como JSON para los
//!   tests y el servicio.
//!
//! El dueño completo (desinstalaciones y proveedores conocidos) llega en el prompt 09.

#![forbid(unsafe_code)]

mod diagnosis;
mod eval;
mod explain;
mod owner;
mod query;
mod render;
mod simulate;

pub use diagnosis::{
    Action, Arbitration, BlockStrength, Case, Connection, Diagnosis, Evidence, ExceptionGroup,
    ExceptionReason, FilterRef, FilterSummary, InstallState, LayerSimulation, LayerSummary,
    OthersAllowed, OwnerCategory, OwnerStatus, Program, ProviderSummary, RewallPosition,
    SubLayerDecision, SubLayerResult, SubLayerSummary, Verdict,
};
pub use eval::{FilterMatch, eval_condition, eval_field, eval_filter};
pub use explain::{explain_event, explain_program};
pub use query::{NULL_SID, Query, Truth};
pub use render::{render_json, render_text};
pub use simulate::simulate_layer;

#[cfg(test)]
mod tests;
