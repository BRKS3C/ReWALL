//! Motor de diagnóstico de ReWALL: explica por qué un programa no tiene red y quién es el dueño
//! del filtro que lo bloquea (`PLANS.md`, "Especificación del diagnóstico"). Rust puro: pregunta
//! al sistema solo a través de [`rewall_model::SystemProbe`].
//!
//! - [`explain_event`]: explica un evento de descarte (pasos 1–10 del plan) y devuelve un
//!   [`Diagnosis`].
//! - [`explain_program`]: explica un programa sin evento ([`Query`]) con el simulador de
//!   arbitraje ([`simulate_layer`]), que evalúa las condiciones con lógica de tres valores
//!   ([`eval_filter`], [`Truth`]).
//! - El programa ([`Program`]) lleva su identidad ([`IdentityStatus`]): nombre legible, editor
//!   y firma digital, que da el sistema.
//! - [`render_text`] lo pinta en español para el usuario y [`render_json`], como JSON para los
//!   tests y el servicio.
//! - El dueño del filtro ([`OwnerStatus`]) sale de la tabla de proveedores conocidos
//!   ([`known_objects`]) y de las pruebas que da el sistema (servicio, programas, "Programas
//!   instalados" y pistas de la tabla).
//! - [`classify_event`] separa el ruido de los descartes que importan (requisito R08), y
//!   [`DropGroups`] agrupa los repetidos (mismo programa, filtro y destino).

#![forbid(unsafe_code)]

mod diagnosis;
mod eval;
mod explain;
mod known;
mod noise;
mod owner;
mod query;
mod render;
mod simulate;

pub use diagnosis::{
    Action, Arbitration, BlockStrength, Case, CategorySource, Connection, Diagnosis, Evidence,
    ExceptionGroup, ExceptionReason, FilterRef, FilterSummary, IdentityStatus, InstallState,
    LayerSimulation, LayerSummary, OthersAllowed, OwnerCategory, OwnerStatus, ProductKind, Program,
    ProviderSummary, RewallPosition, SubLayerDecision, SubLayerResult, SubLayerSummary,
    UninstallMatch, Verdict,
};
pub use eval::{FilterMatch, eval_condition, eval_field, eval_filter};
pub use explain::{explain_event, explain_program};
pub use known::{
    InstallHints, KnownCategory, KnownObject, KnownObjectKind, known_objects, known_provider,
    known_sublayer,
};
pub use noise::{
    Destination, DropGroup, DropGroups, DropKey, EventClass, Grouped, LOCAL_DISCOVERY_UDP_PORTS,
    NoiseReason, classify_event, group_events,
};
pub use query::{NULL_SID, Query, Truth};
pub use render::{render_json, render_text};
pub use simulate::simulate_layer;

#[cfg(test)]
mod tests;
