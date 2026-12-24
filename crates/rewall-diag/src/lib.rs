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
//! - El diagnóstico son **datos, sin frases en ningún idioma** (R42): así viaja del servicio a la
//!   interfaz, con `serde`. Lo redacta quien lo enseña, en el [`Lang`](rewall_model::Lang) del
//!   usuario: [`render_text`], como texto (con detalles, [`render_text_with`]), y
//!   [`render_json`], como JSON para personas y scripts. Los textos, con sus dos idiomas, están
//!   juntos en `texts.rs`. Los de fuera se limpian antes de imprimirlos ([`display_text`]).
//! - El dueño del filtro ([`OwnerStatus`]) sale de la tabla de proveedores conocidos
//!   ([`known_objects`]) y de las pruebas que da el sistema (servicio, programas, "Programas
//!   instalados" y pistas de la tabla).
//! - [`status_report`] dice qué cortafuegos tienen objetos en WFP, por peso, y avisa de los
//!   huérfanos y de los empates (`rewall status`, R10); [`render_status_text`] lo pinta.
//! - [`classify_event`] separa el ruido de los descartes que importan (requisito R08), y
//!   [`DropGroups`] agrupa los repetidos (mismo programa, filtro y destino; los filtros que ya no
//!   existen, juntos).

#![forbid(unsafe_code)]

mod appid;
mod cache;
mod diagnosis;
mod eval;
mod explain;
mod json;
mod known;
mod noise;
mod owner;
mod query;
mod render;
mod simulate;
mod status;
mod text;
mod texts;

pub use appid::{app_id_key, windows_fold};
pub use cache::{CACHE_TTL, CachedProbe, RenewedProbe};
pub use diagnosis::{
    Action, Arbitration, BlockStrength, Case, CategorySource, Connection, Diagnosis, Evidence,
    ExceptionGroup, ExceptionReason, FilterRef, FilterSummary, IdentityStatus, InstallState,
    LayerSimulation, LayerSummary, Note, OthersAllowed, OwnerCategory, OwnerName, OwnerStatus,
    ProductKind, Program, ProviderSummary, RewallPosition, SubLayerDecision, SubLayerResult,
    SubLayerSummary, UninstallMatch, Verdict,
};
pub use eval::{FilterMatch, eval_condition, eval_field, eval_filter};
pub use explain::{changed_file, describe_program, explain_event, explain_program, identity_since};
pub use json::{DiagnosisJson, render_json};
pub use known::{
    InstallHints, KnownCategory, KnownName, KnownObject, KnownObjectKind, VolatileProvider,
    known_objects, known_provider, known_sublayer, known_volatile_provider,
    known_volatile_providers,
};
pub use noise::{
    Destination, DropGroup, DropGroups, DropKey, EventClass, GoneFilters, Grouped,
    LOCAL_DISCOVERY_UDP_PORTS, NoiseReason, classify_event, filter_is_gone, group_events,
    is_inbound_block,
};
pub use query::{NULL_SID, Query, Truth};
pub use render::{Actions, Explanation, TextOptions, explanation, render_text, render_text_with};
pub use simulate::simulate_layer;
pub use status::{
    EventCollection, HistoryProblem, HistoryStatus, ProviderStatus, StateSource, StatusReport,
    SubLayerStatus, WeightTie, render_status_json, render_status_text, status_report,
};
pub use text::{display_text, json_for_terminal};

#[cfg(test)]
mod tests;
