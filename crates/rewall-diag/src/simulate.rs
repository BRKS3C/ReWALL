//! Simulador de arbitraje de una capa (`PLANS.md`, "Simulador de arbitraje"; `SKILLS.md`, "Cómo
//! decide WFP" y "Permitir y bloquear, blandos y duros; vetos").
//!
//! 1. Toma los filtros activos de la capa: sin `FWPM_FILTER_FLAG_DISABLED` y sin
//!    `FWPM_FILTER_FLAG_BOOTTIME`, que solo actúan hasta que arranca BFE ⚠️ (deducido de
//!    `SKILLS.md`, "Persistentes, de arranque…": si hay foto, BFE está en marcha).
//! 2. Los agrupa por subcapa y recorre las subcapas de más a menos peso; dentro de cada una, los
//!    filtros de más a menos peso efectivo (a igual peso, por `filterId`, solo para que el
//!    resultado sea estable: Windows no documenta ese orden).
//! 3. Cada subcapa sale con la acción del primer filtro que coincide **seguro** (`Sí`) y decide:
//!    permitir o bloquear con su derecho, o "decide el driver" si es un callout terminante.
//!    - `FWP_ACTION_CALLOUT_INSPECTION` nunca devuelve permitir ni bloquear, y `CONTINUE` y
//!      `NONE` tampoco deciden: se saltan. `FWP_ACTION_CALLOUT_UNKNOWN` puede decidir o seguir:
//!      se salta en el caso general y se anota como excepción ⚠️ (de las definiciones de
//!      `FWPM_ACTION0`). Una acción desconocida se trata igual.
//!    - Los filtros que coinciden según lo que no se sabe (`Depende`) no deciden el caso
//!      general: se cuentan como dudosos y se prueban como excepciones.
//!    - Empate de peso ⚠️: si coinciden filtros normales que harían lo mismo, decide el
//!      primero; si harían cosas distintas, la subcapa sale `Depends`. Un callout empatado con
//!      un filtro normal no decide el caso general: queda como excepción. Motivo: Microsoft no
//!      documenta el orden a igual peso ("Filter Weight Assignment" solo avisa de que da
//!      problemas), lo que decida un driver no se puede saber sin probar, y en el caso real del
//!      2026-12-18 el evento citó el bloqueo `amwall default-catch-all` (90255) y no el callout
//!      `amwall block-connection-tcp-templates` (90253), que tiene el mismo peso.
//! 4. Combina las subcapas con la tabla de "Filter Arbitration": una acción dura no la cambia
//!    ningún filtro de una subcapa con menos peso; una blanda, sí. El bloqueo de un filtro es
//!    siempre duro. Un callout puede permitir o bloquear, blando o duro, y vetar un permiso
//!    duro ⚠️ (la tabla dice que por defecto sus acciones son blandas, pero el driver puede
//!    quitar el derecho). Sin coincidencias, la capa permite.
//! 5. El veredicto es el del caso general. Cada filtro dudoso se prueba aplicándolo (como si
//!    coincidiera y fuera el primero de su peso): si cambia el veredicto, es una excepción.

use std::cmp::Reverse;
use std::collections::HashMap;

use rewall_model::{ActionType, Filter, Key, SubLayer, WfpSnapshot, flags, known_name};

use crate::diagnosis::{
    ExceptionGroup, ExceptionReason, FilterRef, LayerSimulation, SubLayerDecision, SubLayerResult,
    Verdict,
};
use crate::eval::eval_filter;
use crate::query::{Query, Truth};

/// Cuántos filtros se citan como ejemplo (excepciones y bloqueos superados).
pub(crate) const MAX_EXAMPLES: usize = 3;

/// Qué hace un filtro si coincide.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Permit {
        hard: bool,
    },
    /// El bloqueo de un filtro es siempre duro.
    Block,
    /// Un callout: `terminating` si siempre devuelve permitir o bloquear.
    Callout {
        terminating: bool,
    },
    /// No decide nada (`CONTINUE`, `NONE`, `CALLOUT_INSPECTION`).
    Pass,
}

impl Kind {
    fn of(filter: &Filter) -> Self {
        let clear_right = filter.flags.contains(flags::filter::CLEAR_ACTION_RIGHT);
        match filter.action.action_type {
            ActionType::Permit => Self::Permit { hard: clear_right },
            ActionType::Block => Self::Block,
            ActionType::CalloutTerminating => Self::Callout { terminating: true },
            // Puede decidir o seguir; una acción desconocida, igual.
            ActionType::CalloutUnknown | ActionType::Unknown(_) => {
                Self::Callout { terminating: false }
            }
            ActionType::CalloutInspection
            | ActionType::Continue
            | ActionType::None
            | ActionType::NoneNoMatch => Self::Pass,
        }
    }
}

struct Entry<'a> {
    filter: &'a Filter,
    truth: Truth,
    unknown_fields: Vec<Key>,
    kind: Kind,
}

struct Group<'a> {
    key: &'a Key,
    sublayer: Option<&'a SubLayer>,
    /// Índices de `Prepared::entries`, de más a menos peso efectivo.
    order: Vec<usize>,
}

struct Prepared<'a> {
    entries: Vec<Entry<'a>>,
    /// De más a menos peso.
    groups: Vec<Group<'a>>,
}

/// La salida de una subcapa en una pasada.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    NoMatch,
    Filter {
        permit: bool,
        hard: bool,
        by: usize,
    },
    Driver {
        by: usize,
    },
    /// Filtros empatados que harían cosas distintas: `(permit, hard, by)` de cada resultado.
    Tie(Vec<(bool, bool, usize)>),
}

impl Decision {
    fn by(&self) -> Option<usize> {
        match self {
            Self::NoMatch => None,
            Self::Filter { by, .. } | Self::Driver { by } => Some(*by),
            Self::Tie(list) => list.first().map(|(_, _, by)| *by),
        }
    }
}

/// Estado de la capa tras unas subcapas: la acción que va ganando, su derecho y quién la puso.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    permit: bool,
    hard: bool,
    by: usize,
}

struct Run {
    verdict: Verdict,
    decided_by: Option<usize>,
    /// Por grupo: su decisión y cuántos filtros dudosos van antes o empatan.
    decisions: Vec<(Decision, usize)>,
}

fn prepare<'a>(snapshot: &'a WfpSnapshot, layer: &Key, query: &Query) -> Prepared<'a> {
    let mut entries = Vec::new();
    let mut groups: Vec<Group<'a>> = Vec::new();
    for filter in snapshot.filters() {
        if filter.layer_key != *layer || filter.is_disabled() || filter.is_boot_time() {
            continue;
        }
        let m = eval_filter(&filter.conditions, query);
        let index = entries.len();
        entries.push(Entry {
            filter,
            truth: m.truth,
            unknown_fields: m.unknown_fields,
            kind: Kind::of(filter),
        });
        match groups.iter_mut().find(|g| *g.key == filter.sublayer_key) {
            Some(group) => group.order.push(index),
            None => groups.push(Group {
                key: &filter.sublayer_key,
                sublayer: snapshot.sublayer(&filter.sublayer_key),
                order: vec![index],
            }),
        }
    }
    for group in &mut groups {
        group.order.sort_by_key(|&i| {
            let f = entries[i].filter;
            (Reverse(f.effective_weight), f.filter_id)
        });
    }
    // Subcapas de más a menos peso (las que no están en la foto, al final). A igual peso, por
    // clave: Windows no documenta el orden ⚠️.
    groups.sort_by(|a, b| {
        let wa = a.sublayer.map(|s| s.weight);
        let wb = b.sublayer.map(|s| s.weight);
        wb.cmp(&wa)
            .then_with(|| a.key.to_string().cmp(&b.key.to_string()))
    });
    Prepared { entries, groups }
}

/// La decisión de una subcapa en el caso general y cuántos filtros dudosos van antes o
/// empatan con el que decide.
fn decide(p: &Prepared<'_>, group: &Group<'_>) -> (Decision, usize) {
    let order = &group.order;
    let mut doubtful = 0;
    let mut start = 0;
    while start < order.len() {
        let weight = p.entries[order[start]].filter.effective_weight;
        let end = order[start..]
            .iter()
            .position(|&i| p.entries[i].filter.effective_weight != weight)
            .map_or(order.len(), |n| start + n);
        let tie = &order[start..end];

        let mut outcomes: Vec<(bool, bool, usize)> = Vec::new();
        let mut drivers: Vec<usize> = Vec::new();
        for &i in tie {
            let entry = &p.entries[i];
            match (entry.truth, entry.kind) {
                (_, Kind::Pass) | (Truth::No, _) => {}
                (Truth::Depends, _) | (Truth::Yes, Kind::Callout { terminating: false }) => {
                    doubtful += 1;
                }
                (Truth::Yes, Kind::Callout { terminating: true }) => drivers.push(i),
                (Truth::Yes, Kind::Permit { hard }) => push_outcome(&mut outcomes, true, hard, i),
                (Truth::Yes, Kind::Block) => push_outcome(&mut outcomes, false, true, i),
            }
        }
        match outcomes.as_slice() {
            [] => {
                if let Some(&by) = drivers.first() {
                    return (Decision::Driver { by }, doubtful);
                }
            }
            [(permit, hard, by)] => {
                return (
                    Decision::Filter {
                        permit: *permit,
                        hard: *hard,
                        by: *by,
                    },
                    doubtful + drivers.len(),
                );
            }
            _ => return (Decision::Tie(outcomes), doubtful + drivers.len()),
        }
        start = end;
    }
    (Decision::NoMatch, doubtful)
}

/// La decisión de una subcapa si el filtro `forced` coincidiera y fuera el primero entre los de
/// su peso (para probar una excepción). `None` si no cambia nada: va después del que decide en
/// el caso general, o no decide.
///
/// Basta con mirar su peso: en el caso general no decide ningún filtro antes del que decide, así
/// que uno forzado con más o el mismo peso es el primero. Así, probar cada dudoso cuesta lo que
/// combinar las subcapas, no lo que recorrer otra vez todos los filtros.
fn forced_decision(p: &Prepared<'_>, general: &Decision, forced: usize) -> Option<Decision> {
    let entry = &p.entries[forced];
    if let Some(by) = general.by()
        && entry.filter.effective_weight < p.entries[by].filter.effective_weight
    {
        return None;
    }
    match entry.kind {
        Kind::Permit { hard } => Some(Decision::Filter {
            permit: true,
            hard,
            by: forced,
        }),
        Kind::Block => Some(Decision::Filter {
            permit: false,
            hard: true,
            by: forced,
        }),
        Kind::Callout { .. } => Some(Decision::Driver { by: forced }),
        Kind::Pass => None,
    }
}

fn push_outcome(outcomes: &mut Vec<(bool, bool, usize)>, permit: bool, hard: bool, by: usize) {
    if !outcomes.iter().any(|(p, h, _)| *p == permit && *h == hard) {
        outcomes.push((permit, hard, by));
    }
}

/// Aplica la salida de una subcapa a los estados posibles de la capa.
fn apply(states: &[Option<State>], decision: &Decision) -> Vec<Option<State>> {
    let mut out: Vec<Option<State>> = Vec::new();
    for &state in states {
        for next in transitions(state, decision) {
            if !out.contains(&next) {
                out.push(next);
            }
        }
    }
    out
}

/// Los estados a los que puede pasar uno al salir una subcapa.
fn transitions(state: Option<State>, decision: &Decision) -> Vec<Option<State>> {
    // Una acción dura no la cambia un filtro de una subcapa con menos peso; una blanda, sí.
    // Un permiso blando tras otro permiso no cambia nada que explicar: sigue respondiendo el
    // primero (el que ganó a un bloqueo en su subcapa, como "Allow curl.exe" frente al
    // catch-all, y no el permiso general del Firewall de Windows que viene después). Un permiso
    // duro sí se cita, porque es el que impide que lo bloquee una subcapa de menos peso.
    let filter = |permit: bool, hard: bool, by: usize| match state {
        Some(s) if s.hard => state,
        Some(s) if s.permit && permit && !hard => Some(State { by: s.by, ..s }),
        _ => Some(State { permit, hard, by }),
    };
    match decision {
        Decision::NoMatch => vec![state],
        Decision::Filter { permit, hard, by } => vec![filter(*permit, *hard, *by)],
        Decision::Tie(list) => list.iter().map(|&(p, h, by)| filter(p, h, by)).collect(),
        Decision::Driver { by } => match state {
            // Nadie cambia un bloqueo duro.
            Some(State {
                permit: false,
                hard: true,
                ..
            }) => vec![state],
            // Un permiso duro solo lo anula el veto de un callout.
            Some(State {
                permit: true,
                hard: true,
                ..
            }) => vec![
                state,
                Some(State {
                    permit: false,
                    hard: true,
                    by: *by,
                }),
            ],
            _ => [(true, false), (false, false), (true, true), (false, true)]
                .into_iter()
                .map(|(permit, hard)| {
                    Some(State {
                        permit,
                        hard,
                        by: *by,
                    })
                })
                .collect(),
        },
    }
}

/// Veredicto de unos estados posibles: sin estado (nada coincidió), la capa permite.
fn verdict_of(states: &[Option<State>]) -> Verdict {
    let permits = states.iter().filter(|s| s.is_none_or(|s| s.permit)).count();
    match permits {
        0 => Verdict::Blocked,
        n if n == states.len() => Verdict::Permitted,
        _ => Verdict::Depends,
    }
}

/// Combina las decisiones de las subcapas, de más a menos peso: el veredicto y el filtro que lo
/// decide (o, si depende, el que lo deja sin decidir).
fn combine<'d>(decisions: impl Iterator<Item = &'d Decision>) -> (Verdict, Option<usize>) {
    let mut states: Vec<Option<State>> = vec![None];
    let mut pending: Option<usize> = None;
    for decision in decisions {
        let before = verdict_of(&states);
        states = apply(&states, decision);
        let after = verdict_of(&states);
        if after == Verdict::Depends {
            if before != Verdict::Depends {
                pending = decision.by();
            }
        } else {
            pending = None;
        }
    }
    let verdict = verdict_of(&states);
    let decided_by = match verdict {
        Verdict::Depends => pending,
        _ => states.first().copied().flatten().map(|s| s.by),
    };
    (verdict, decided_by)
}

/// El caso general: cada subcapa con lo que coincide seguro.
fn run(p: &Prepared<'_>) -> Run {
    let decisions: Vec<(Decision, usize)> = p.groups.iter().map(|g| decide(p, g)).collect();
    let (verdict, decided_by) = combine(decisions.iter().map(|(d, _)| d));
    Run {
        verdict,
        decided_by,
        decisions,
    }
}

fn sublayer_name(group: &Group<'_>) -> String {
    group
        .sublayer
        .map_or_else(|| group.key.to_string(), |s| s.name.clone())
}

fn filter_ref(p: &Prepared<'_>, index: usize) -> FilterRef {
    let filter = p.entries[index].filter;
    let group = p.groups.iter().find(|g| *g.key == filter.sublayer_key);
    FilterRef {
        filter_id: filter.filter_id,
        name: filter.name.clone(),
        action: filter.action.action_type.name().to_owned(),
        weight_range: filter.weight_range(),
        sublayer: group.map_or_else(|| filter.sublayer_key.to_string(), sublayer_name),
        sublayer_weight: group.and_then(|g| g.sublayer).map(|s| s.weight),
    }
}

/// Nombre corto de un campo: `IP_REMOTE_ADDRESS`.
pub(crate) fn field_name(key: &Key) -> String {
    key.guid()
        .and_then(known_name)
        .map(|n| n.strip_prefix("FWPM_CONDITION_").unwrap_or(n).to_owned())
        .unwrap_or_else(|| key.to_string())
}

/// Nombre corto de una capa: `ALE_AUTH_CONNECT_V4`.
pub(crate) fn layer_name(key: &Key) -> String {
    key.guid()
        .and_then(known_name)
        .map(|n| n.strip_prefix("FWPM_LAYER_").unwrap_or(n).to_owned())
        .unwrap_or_else(|| key.to_string())
}

/// Simula el arbitraje de una capa para una consulta.
pub fn simulate_layer(snapshot: &WfpSnapshot, layer: &Key, query: &Query) -> LayerSimulation {
    let p = prepare(snapshot, layer, query);
    let general = run(&p);

    let sublayers = p
        .groups
        .iter()
        .zip(&general.decisions)
        .map(|(group, (decision, doubtful))| {
            let kind = match decision {
                Decision::NoMatch => SubLayerDecision::NoMatch,
                Decision::Filter {
                    permit: true, hard, ..
                } => SubLayerDecision::Permit { hard: *hard },
                Decision::Filter {
                    permit: false,
                    hard,
                    ..
                } => SubLayerDecision::Block { hard: *hard },
                Decision::Driver { .. } => SubLayerDecision::Driver,
                Decision::Tie(_) => SubLayerDecision::Depends,
            };
            SubLayerResult {
                key: group.key.clone(),
                name: sublayer_name(group),
                weight: group.sublayer.map(|s| s.weight),
                decision: kind,
                filter: decision.by().map(|i| filter_ref(&p, i)),
                doubtful_before: *doubtful,
            }
        })
        .collect();

    let (overridden, overridden_count) = overridden(&p, &general);
    LayerSimulation {
        layer: layer.clone(),
        layer_name: layer_name(layer),
        verdict: general.verdict,
        decided_by: general.decided_by.map(|i| filter_ref(&p, i)),
        sublayers,
        overridden,
        overridden_count,
        exceptions: exceptions(&p, &general),
    }
}

/// Filtros de la subcapa que decide que también coincidían, con menos peso, y habrían hecho lo
/// contrario.
fn overridden(p: &Prepared<'_>, general: &Run) -> (Vec<FilterRef>, usize) {
    let Some(by) = general.decided_by else {
        return (Vec::new(), 0);
    };
    if general.verdict == Verdict::Depends {
        return (Vec::new(), 0);
    }
    let winner = &p.entries[by];
    let winner_permits = matches!(winner.kind, Kind::Permit { .. });
    let Some(group) = p.groups.iter().find(|g| g.order.contains(&by)) else {
        return (Vec::new(), 0);
    };
    let losers: Vec<usize> = group
        .order
        .iter()
        .copied()
        .filter(|&i| {
            let e = &p.entries[i];
            e.filter.effective_weight < winner.filter.effective_weight
                && e.truth == Truth::Yes
                && match e.kind {
                    Kind::Permit { .. } => !winner_permits,
                    Kind::Block => winner_permits,
                    _ => false,
                }
        })
        .collect();
    let refs = losers
        .iter()
        .take(MAX_EXAMPLES)
        .map(|&i| filter_ref(p, i))
        .collect();
    (refs, losers.len())
}

/// Prueba cada filtro dudoso: si aplicarlo cambia el veredicto, es una excepción.
fn exceptions(p: &Prepared<'_>, general: &Run) -> Vec<ExceptionGroup> {
    let deciders: Vec<usize> = general
        .decisions
        .iter()
        .filter_map(|(d, _)| d.by())
        .collect();
    let mut groups: Vec<(ExceptionReason, Verdict, Vec<usize>)> = Vec::new();
    let mut group_index: HashMap<(ExceptionReason, Verdict), usize> = HashMap::new();
    for (g, (group, (decision, _))) in p.groups.iter().zip(&general.decisions).enumerate() {
        // Peso del filtro normal que decide la subcapa, para saber si un callout empata.
        let decider_weight = match decision {
            Decision::Filter { by, .. } => Some(p.entries[*by].filter.effective_weight),
            Decision::Tie(list) => list
                .first()
                .map(|(_, _, by)| p.entries[*by].filter.effective_weight),
            Decision::NoMatch | Decision::Driver { .. } => None,
        };
        for &i in &group.order {
            let entry = &p.entries[i];
            let reason = match (entry.truth, entry.kind) {
                (_, Kind::Pass) | (Truth::No, _) => continue,
                (Truth::Depends, _) => ExceptionReason::Unknown {
                    fields: entry.unknown_fields.iter().map(field_name).collect(),
                },
                (Truth::Yes, Kind::Callout { terminating }) if !deciders.contains(&i) => {
                    if terminating && decider_weight == Some(entry.filter.effective_weight) {
                        ExceptionReason::SameWeight
                    } else {
                        ExceptionReason::Driver
                    }
                }
                (Truth::Yes, _) => continue,
            };
            // Solo cambia la decisión de su subcapa: se combinan otra vez las subcapas.
            let Some(forced) = forced_decision(p, decision, i) else {
                continue;
            };
            let (verdict, _) = combine(
                general
                    .decisions
                    .iter()
                    .enumerate()
                    .map(|(k, (d, _))| if k == g { &forced } else { d }),
            );
            if verdict == general.verdict {
                continue;
            }
            match group_index.get(&(reason.clone(), verdict)) {
                Some(&k) => groups[k].2.push(i),
                None => {
                    group_index.insert((reason.clone(), verdict), groups.len());
                    groups.push((reason, verdict, vec![i]));
                }
            }
        }
    }
    groups
        .into_iter()
        .map(|(reason, verdict, list)| ExceptionGroup {
            reason,
            verdict,
            count: list.len(),
            examples: list
                .iter()
                .take(MAX_EXAMPLES)
                .map(|&i| filter_ref(p, i))
                .collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests;
