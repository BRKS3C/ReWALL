//! `explain_event` explica un evento de descarte siguiendo los pasos de `PLANS.md`, "Pasos para
//! explicar un evento", y `explain_program`, un programa sin evento con el simulador de
//! arbitraje.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;
use std::path::Path;

use rewall_model::flags::{FILTER_FLAGS, provider as provider_flags};
use rewall_model::identity::REWALL_SUBLAYER_WEIGHT;
use rewall_model::{
    ActionStrength, ActionType, Condition, Direction, Filter, Guid, Key, NetEvent, NetEventKind,
    ProbeError, ProbeReason, ProbeSubject, ProgramIdentity, Provider, SubLayer, SystemProbe,
    UtcTime, WfpSnapshot, known_name, layer, wellknown as wk,
};

use crate::diagnosis::{
    Action, Arbitration, BlockStrength, Case, Connection, Diagnosis, ExceptionReason,
    FilterSummary, IdentityStatus, InstallState, LayerSimulation, LayerSummary, Note,
    OthersAllowed, OwnerCategory, OwnerName, OwnerStatus, Program, ProviderSummary, RewallPosition,
    SubLayerSummary, Verdict,
};
use crate::eval::{condition_letter_case, eval_field, filter_letter_case};
use crate::owner;
use crate::query::{NULL_SID, Query, Truth};
use crate::simulate::simulate_layer;

/// Explica un evento de descarte con la foto del estado de WFP del momento.
///
/// Nunca falla: lo que no encuentra en la foto o no puede comprobar en el sistema queda en
/// `None` o en las notas.
pub fn explain_event(
    snapshot: &WfpSnapshot,
    event: &NetEvent,
    probe: &dyn SystemProbe,
) -> Diagnosis {
    let mut notes = Vec::new();
    let mut diagnosis = Diagnosis {
        program: program_of(event, probe),
        verdict: Verdict::Blocked,
        connection: Some(connection_of(event)),
        query: None,
        filter_id: None,
        layer: None,
        filter: None,
        sublayer: None,
        provider: None,
        strength: None,
        arbitration: None,
        owner: None,
        others: None,
        simulation: Vec::new(),
        case: None,
        actions: Vec::new(),
        notes: Vec::new(),
    };

    let (filter_id, layer_id, capability) = match event.kind {
        NetEventKind::ClassifyDrop {
            filter_id,
            layer_id,
            ..
        } => (filter_id, Some(layer_id), false),
        NetEventKind::CapabilityDrop { filter_id, .. } => (filter_id, None, true),
        NetEventKind::Other(event_type) => {
            diagnosis.verdict = Verdict::Unknown;
            diagnosis.notes.push(Note::NotADrop { event_type });
            return diagnosis;
        }
    };

    // Paso 2: el filtro.
    diagnosis.filter_id = Some(filter_id);
    let filter = snapshot.filter_by_id(filter_id);

    // Paso 1: la capa (la del evento o, en los de capacidades, la del filtro).
    let layer_info = match layer_id {
        Some(id) => {
            let info = snapshot.layer_by_id(id);
            if info.is_none() {
                notes.push(Note::LayerMissing { layer_id: id });
            }
            info
        }
        None => filter.and_then(|f| snapshot.layer(&f.layer_key)),
    };
    diagnosis.layer = layer_info.map(|l| layer_summary(l.layer_id, &l.key, &l.name));
    if let Some(layer) = &diagnosis.layer
        && layer.discard
    {
        notes.push(Note::DiscardLayer {
            layer: layer.name.clone(),
        });
    }

    // Una regla que le daría paso y que Windows no aplica. A una app de la Store sin la capacidad
    // de red no se lo daría ninguna.
    let query = Query::from_event(event);
    let letter_case = layer_info
        .map(|l| &l.key)
        .or(filter.map(|f| &f.layer_key))
        .filter(|_| !capability)
        .and_then(|layer| letter_case_permit(snapshot, layer, &query));

    let Some(filter) = filter else {
        if capability {
            diagnosis.strength = Some(BlockStrength::Capability);
            diagnosis.case = Some(Case::Capability);
            notes.push(Note::Capability);
        } else {
            diagnosis.case = Some(Case::FilterGone);
            diagnosis.actions.push(Action::Retry);
            notes.push(Note::FilterGone { filter_id });
        }
        notes.extend(letter_case);
        diagnosis.notes = notes;
        return diagnosis;
    };
    diagnosis.filter = Some(filter_summary(filter));
    if let Some(layer) = layer_info
        && layer.key != filter.layer_key
    {
        notes.push(Note::OtherLayer {
            filter_id: filter.filter_id,
            filter_layer: layer_label(&filter.layer_key),
            event_layer: layer_label(&layer.key),
        });
    }

    notes.extend(letter_case);

    // Pasos 3 a 8 y 10.
    analyze_block(
        &mut diagnosis,
        &mut notes,
        snapshot,
        filter,
        capability,
        &query,
        probe,
    );
    diagnosis.notes = notes;
    diagnosis
}

/// Explica un programa sin evento, con el simulador de arbitraje (`PLANS.md`, "Simulador de
/// arbitraje" y CA2/CA3).
///
/// Simula `ALE_AUTH_CONNECT` (o `ALE_AUTH_RECV_ACCEPT` si la consulta es de entrada) en v4 y
/// v6, o solo en la versión del destino si la consulta lo da. El veredicto es el del caso
/// general de cada capa ([`LayerSimulation`]): bloqueado si alguna capa bloquea, permitido si
/// todas permiten y, si no, depende. Si bloquea, el filtro que decide se analiza igual que el
/// de un evento: subcapa, proveedor, dueño, caso, acciones y "por qué otros sí".
pub fn explain_program(
    snapshot: &WfpSnapshot,
    query: &Query,
    probe: &dyn SystemProbe,
) -> Diagnosis {
    let mut notes = Vec::new();
    let simulation: Vec<LayerSimulation> = layers_for(query)
        .iter()
        .map(|layer| simulate_layer(snapshot, &Key::Guid(*layer), query))
        .collect();

    let any = |v: Verdict| simulation.iter().any(|s| s.verdict == v);
    let verdict = if any(Verdict::Blocked) {
        Verdict::Blocked
    } else if any(Verdict::Depends) {
        Verdict::Depends
    } else {
        Verdict::Permitted
    };
    // La capa que se explica: la primera con ese veredicto.
    let primary = simulation.iter().find(|s| s.verdict == verdict);
    let filter = primary
        .and_then(|s| s.decided_by.as_ref())
        .and_then(|f| snapshot.filter_by_id(f.filter_id));

    let mut diagnosis = Diagnosis {
        program: program_from(
            query.app_id.as_deref(),
            query.package_sid.as_deref(),
            None,
            probe,
        ),
        verdict,
        connection: None,
        query: Some(query.clone()),
        filter_id: filter.map(|f| f.filter_id),
        layer: primary.map(|s| {
            let layer_id = snapshot.layer(&s.layer).map_or(0, |l| l.layer_id);
            layer_summary(layer_id, &s.layer, "")
        }),
        filter: filter.map(filter_summary),
        sublayer: None,
        provider: None,
        strength: None,
        arbitration: None,
        owner: None,
        others: None,
        simulation: Vec::new(),
        case: None,
        actions: Vec::new(),
        notes: Vec::new(),
    };

    match (verdict, filter) {
        (Verdict::Blocked, Some(filter)) => {
            notes.extend(letter_case_permit(snapshot, &filter.layer_key, query));
            analyze_block(
                &mut diagnosis,
                &mut notes,
                snapshot,
                filter,
                false,
                query,
                probe,
            );
        }
        (_, Some(filter)) => {
            diagnosis.sublayer = snapshot
                .sublayer(&filter.sublayer_key)
                .map(sublayer_summary);
            diagnosis.provider = provider_of(snapshot, filter)
                .map(|(p, from_sublayer)| provider_summary(p, from_sublayer));
        }
        (_, None) => {}
    }
    if query.app_id.is_none() {
        notes.push(Note::ProgramNotGiven);
    }
    if simulation
        .iter()
        .flat_map(|s| &s.exceptions)
        .any(|e| e.reason == ExceptionReason::SameWeight)
    {
        // ReWALL da por bueno el filtro normal, que fue lo que pasó en el caso real de amwall.
        notes.push(Note::SameWeightFilters);
    }
    diagnosis.simulation = simulation;
    diagnosis.notes = notes;
    diagnosis
}

/// Capas que se simulan para una consulta.
fn layers_for(query: &Query) -> Vec<Guid> {
    let (v4, v6) = match query.direction {
        Some(Direction::Inbound) => (
            wk::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            wk::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        ),
        _ => (
            wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            wk::FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        ),
    };
    match query.remote_addr.or(query.local_addr) {
        Some(IpAddr::V4(_)) => vec![v4],
        Some(IpAddr::V6(_)) => vec![v6],
        None => vec![v4, v6],
    }
}

/// El proveedor que responde de un filtro y si se tomó el de su subcapa.
fn provider_of<'a>(snapshot: &'a WfpSnapshot, filter: &'a Filter) -> Option<(&'a Provider, bool)> {
    snapshot
        .effective_provider(filter)
        .and_then(|k| snapshot.provider(k))
        .map(|p| (p, filter.provider_key.is_none()))
}

/// Pasos 3 a 10 para el filtro que bloquea (de un evento o del simulador).
fn analyze_block(
    diagnosis: &mut Diagnosis,
    notes: &mut Vec<Note>,
    snapshot: &WfpSnapshot,
    filter: &Filter,
    capability: bool,
    query: &Query,
    probe: &dyn SystemProbe,
) {
    // Paso 3: la subcapa.
    let sublayer = snapshot.sublayer(&filter.sublayer_key);
    if sublayer.is_none() {
        notes.push(Note::SubLayerMissing {
            key: filter.sublayer_key.clone(),
        });
    }
    diagnosis.sublayer = sublayer.map(sublayer_summary);

    // Paso 4: el proveedor (el del filtro o, si no tiene, el de su subcapa).
    let provider_key = snapshot.effective_provider(filter);
    let provider = provider_key.and_then(|k| snapshot.provider(k));
    if let (Some(key), None) = (provider_key, provider) {
        notes.push(Note::ProviderMissing { key: key.clone() });
    }
    diagnosis.provider = provider.map(|p| provider_summary(p, filter.provider_key.is_none()));

    // Paso 5: el tipo de bloqueo.
    let strength = if capability {
        BlockStrength::Capability
    } else {
        match filter.action_strength() {
            Some(ActionStrength::HardBlock) => BlockStrength::Hard,
            Some(ActionStrength::Callout) => BlockStrength::Callout,
            _ => {
                notes.push(Note::NotABlock {
                    action: filter.action.action_type.name().to_owned(),
                });
                BlockStrength::NotABlock
            }
        }
    };
    diagnosis.strength = Some(strength);

    // Pasos 6 y 7: el dueño y si sigue instalado.
    let owner = owner::assess(snapshot, filter, provider, probe);

    // Paso 8: dónde queda su subcapa.
    let arbitration = sublayer.map(|s| arbitration(snapshot, filter, s));

    // Paso 9: por qué otros programas sí.
    if strength == BlockStrength::Hard {
        diagnosis.others = others_allowed(snapshot, filter, query);
    }

    // Caso y paso 10: lo que se puede hacer.
    let case = decide_case(capability, strength, &owner, arbitration.as_ref());
    diagnosis.actions = actions(
        case,
        snapshot,
        filter,
        provider,
        &owner,
        arbitration.as_ref(),
        query.app_id.as_deref(),
    );
    notes.extend(case_notes(case, filter, &owner, arbitration.as_ref()));

    diagnosis.case = case;
    diagnosis.owner = Some(owner);
    diagnosis.arbitration = arbitration;
}

/// La regla que permite el programa en esa capa y que Windows no aplica solo por las mayúsculas de
/// su ruta (D14): la que miraría antes, y cuántas más hay. Es un dato para el usuario: el veredicto
/// es el mismo, porque la regla no casa.
fn letter_case_permit(snapshot: &WfpSnapshot, layer: &Key, query: &Query) -> Option<Note> {
    let mut count = 0usize;
    let (filter, letter) = snapshot
        .filters()
        .iter()
        .filter(|f| {
            f.layer_key == *layer
                && !f.is_disabled()
                && !f.is_boot_time()
                && f.action.action_type == ActionType::Permit
        })
        .filter_map(|f| filter_letter_case(&f.conditions, query).map(|letter| (f, letter)))
        .inspect(|_| count += 1)
        // Las subcapas y, dentro de cada una, los filtros, de más a menos peso.
        .min_by_key(|(f, _)| {
            (
                Reverse(snapshot.sublayer(&f.sublayer_key).map(|s| s.weight)),
                Reverse(f.effective_weight),
                f.filter_id,
            )
        })?;
    Some(Note::PermitLetterCase {
        filter_id: filter.filter_id,
        filter_name: filter.name.clone(),
        owner: owner::name_of(snapshot, filter),
        letter,
        more: count.saturating_sub(1),
    })
}

/// Cuántos ejecutables se citan en "por qué otros sí".
const MAX_OTHER_PROGRAMS: usize = 5;

/// Paso 9: permisos de la misma capa y subcapa que el bloqueo, con más peso, cuyas condiciones
/// de programa (`ALE_APP_ID`) son de otros programas.
fn others_allowed(snapshot: &WfpSnapshot, block: &Filter, query: &Query) -> Option<OthersAllowed> {
    query.app_id.as_ref()?;
    let app_field = Key::Guid(wk::FWPM_CONDITION_ALE_APP_ID);
    let mut permits = 0;
    let mut own = 0;
    // Ordenadas y sin repetir (una lista blanca puede tener miles).
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for filter in snapshot.filters() {
        if filter.layer_key != block.layer_key
            || filter.sublayer_key != block.sublayer_key
            || filter.is_disabled()
            || filter.is_boot_time()
            || filter.action.action_type != ActionType::Permit
            || filter.effective_weight <= block.effective_weight
        {
            continue;
        }
        let apps: Vec<&Condition> = filter
            .conditions
            .iter()
            .filter(|c| c.field == app_field)
            .collect();
        if apps.is_empty() {
            continue;
        }
        match eval_field(apps.iter().copied(), query) {
            // Es para este programa, aunque Windows no la aplique por las mayúsculas de la ruta.
            Truth::No
                if apps
                    .iter()
                    .any(|c| condition_letter_case(c, query).is_some()) =>
            {
                own += 1;
            }
            Truth::No => {
                permits += 1;
                paths.extend(
                    apps.iter()
                        .filter_map(|c| c.value.blob_as_utf16())
                        // Solo las ASCII: la minúscula Unicode del signo Kelvin es la `k`, y el
                        // ejemplo nombraría a otro programa (X-e45e7450ad).
                        .map(|p| p.to_ascii_lowercase()),
                );
            }
            Truth::Yes => own += 1,
            Truth::Depends => {}
        }
    }
    if permits == 0 && own == 0 {
        return None;
    }
    let mut examples: Vec<String> = paths
        .iter()
        .filter_map(|p| p.rsplit('\\').next())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    examples.sort();
    examples.dedup();
    examples.truncate(MAX_OTHER_PROGRAMS);
    Some(OthersAllowed {
        permits,
        programs: paths.len(),
        examples,
        own,
    })
}

fn program_of(event: &NetEvent, probe: &dyn SystemProbe) -> Program {
    let (app, package) = (event.app_id.as_deref(), event.package_sid.as_deref());
    program_from(app, package, Some(event.time), probe)
}

/// La identidad del ejecutable de `path`, si sigue siendo el que había a la hora `since`: de uno creado o
/// cambiado después no se sabe si es el mismo (auditoría de la fase 2, F-b8df06e5cd).
pub fn identity_since(
    probe: &dyn SystemProbe,
    path: &Path,
    since: Option<UtcTime>,
) -> Result<Option<ProgramIdentity>, ProbeError> {
    let identity = probe.program_identity(path)?;
    // La huella, después de leerlo: así también cuenta lo que cambie mientras tanto.
    if let Some(since) = since
        && identity.is_some()
        && probe
            .file_stamp(path)?
            .is_some_and(|stamp| stamp.changed_after(since))
    {
        return Err(changed_file(path));
    }
    Ok(identity)
}

/// El error de un archivo que no es el que había.
pub fn changed_file(path: &Path) -> ProbeError {
    ProbeError {
        what: ProbeSubject::Identity {
            path: path.to_string_lossy().into_owned(),
        },
        reason: ProbeReason::Changed,
    }
}

/// El programa de una ruta NT y un SID de paquete (el SID nulo no es una app de la Store), con
/// su identidad si tiene ruta normal.
/// El programa de una ruta NT, con su ruta normal, su identidad y su nombre según `probe`. Para quien
/// completa lo que el servicio no mira (`rewall` con la explicación que este le da).
pub fn describe_program(
    nt_path: Option<&str>,
    package_sid: Option<&str>,
    probe: &dyn SystemProbe,
) -> Program {
    program_from(nt_path, package_sid, None, probe)
}

fn program_from(
    app_id: Option<&str>,
    package_sid: Option<&str>,
    since: Option<UtcTime>,
    probe: &dyn SystemProbe,
) -> Program {
    let nt_path = app_id.filter(|p| !p.is_empty()).map(str::to_owned);
    let path = nt_path
        .as_deref()
        .and_then(|p| probe.nt_to_dos_path(p).ok().flatten())
        .map(|p| p.to_string_lossy().into_owned());
    let exe_name = path
        .as_deref()
        .or(nt_path.as_deref())
        .and_then(|p| p.rsplit('\\').next())
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let identity = path
        .as_deref()
        .map(|p| match identity_since(probe, Path::new(p), since) {
            Ok(Some(identity)) => IdentityStatus::Known(identity),
            Ok(None) => IdentityStatus::Missing,
            Err(e) => IdentityStatus::Unknown { reason: e.reason },
        });
    let name = readable_name(identity.as_ref(), exe_name.as_deref());
    Program {
        nt_path,
        path,
        exe_name,
        name,
        identity,
        package_sid: package_sid
            .filter(|s| !s.eq_ignore_ascii_case(NULL_SID))
            .map(str::to_owned),
    }
}

/// El nombre legible de un programa: la descripción de su recurso de versión, si no su
/// producto y si no el nombre del ejecutable.
fn readable_name(identity: Option<&IdentityStatus>, exe_name: Option<&str>) -> Option<String> {
    let version = match identity {
        Some(IdentityStatus::Known(identity)) => identity.version.as_ref(),
        _ => None,
    };
    version
        .and_then(|v| usable(v.description.as_deref()).or_else(|| usable(v.product.as_deref())))
        .or(exe_name)
        .map(str::to_owned)
}

/// Un texto que no está vacío ni es solo espacios.
fn usable(text: Option<&str>) -> Option<&str> {
    text.map(str::trim).filter(|t| !t.is_empty())
}

fn connection_of(event: &NetEvent) -> Connection {
    let direction = match event.kind {
        NetEventKind::ClassifyDrop { direction, .. } => Some(direction),
        _ => None,
    };
    Connection {
        time: event.time,
        direction,
        ip_protocol: event.ip_protocol,
        local_addr: event.local_addr,
        local_port: event.local_port,
        remote_addr: event.remote_addr,
        remote_port: event.remote_port,
    }
}

/// Nombre corto de una capa: `ALE_AUTH_CONNECT_V4`.
fn layer_label(key: &Key) -> String {
    key.guid()
        .and_then(known_name)
        .map(|n| n.strip_prefix("FWPM_LAYER_").unwrap_or(n).to_owned())
        .unwrap_or_else(|| key.to_string())
}

fn layer_summary(layer_id: u16, key: &Key, system_name: &str) -> LayerSummary {
    let known = key.guid().and_then(layer::layer_by_key);
    let name = match (known, key.guid().and_then(known_name)) {
        (Some(k), _) => k.short_name().to_owned(),
        (None, Some(n)) => n.strip_prefix("FWPM_LAYER_").unwrap_or(n).to_owned(),
        (None, None) if !system_name.is_empty() => system_name.to_owned(),
        (None, None) => key.to_string(),
    };
    LayerSummary {
        layer_id,
        key: key.clone(),
        discard: name.ends_with("_DISCARD"),
        name,
    }
}

fn filter_summary(filter: &Filter) -> FilterSummary {
    FilterSummary {
        filter_id: filter.filter_id,
        key: filter.key.clone(),
        name: filter.name.clone(),
        description: filter.description.clone(),
        action: filter.action.action_type.name().to_owned(),
        callout_key: filter.action.callout_key.clone(),
        flags: filter.flags.describe(&FILTER_FLAGS),
        weight_range: filter.weight_range(),
        effective_weight: filter.effective_weight,
        persistent: filter.is_persistent(),
        boot_time: filter.is_boot_time(),
        disabled: filter.is_disabled(),
        conditions: filter.conditions.clone(),
    }
}

fn sublayer_summary(sublayer: &SubLayer) -> SubLayerSummary {
    SubLayerSummary {
        key: sublayer.key.clone(),
        name: sublayer.name.clone(),
        weight: sublayer.weight,
        provider_key: sublayer.provider_key.clone(),
    }
}

fn provider_summary(provider: &Provider, from_sublayer: bool) -> ProviderSummary {
    ProviderSummary {
        key: provider.key.clone(),
        name: provider.name.clone(),
        description: provider.description.clone(),
        service_name: provider.service_name.clone(),
        persistent: provider.flags.contains(provider_flags::PERSISTENT),
        from_sublayer,
    }
}

/// ReWALL frente a una subcapa de ese peso.
pub(crate) fn position(weight: u16, rewall_weight: u16) -> RewallPosition {
    match rewall_weight.cmp(&weight) {
        std::cmp::Ordering::Greater => RewallPosition::Above,
        std::cmp::Ordering::Equal => RewallPosition::Tie,
        std::cmp::Ordering::Less => RewallPosition::Below,
    }
}

fn arbitration(snapshot: &WfpSnapshot, filter: &Filter, sublayer: &SubLayer) -> Arbitration {
    // Subcapas que tienen filtros activos en la capa del filtro.
    let in_layer: HashSet<&Key> = snapshot
        .filters()
        .iter()
        .filter(|f| f.layer_key == filter.layer_key && !f.is_disabled())
        .map(|f| &f.sublayer_key)
        .collect();
    let mut heavier: Vec<&SubLayer> = snapshot
        .sublayers()
        .iter()
        .filter(|s| s.weight > sublayer.weight && in_layer.contains(&s.key))
        .collect();
    heavier.sort_by_key(|s| Reverse(s.weight));
    let top_windows = snapshot
        .sublayers()
        .iter()
        .filter(|s| s.key != sublayer.key && owner::is_windows_sublayer(snapshot, s))
        .max_by_key(|s| s.weight);
    Arbitration {
        weight: sublayer.weight,
        heavier: heavier.into_iter().map(sublayer_summary).collect(),
        top_windows: top_windows.map(sublayer_summary),
        rewall_weight: REWALL_SUBLAYER_WEIGHT,
        rewall: position(sublayer.weight, REWALL_SUBLAYER_WEIGHT),
    }
}

fn decide_case(
    capability: bool,
    strength: BlockStrength,
    owner: &OwnerStatus,
    arbitration: Option<&Arbitration>,
) -> Option<Case> {
    if capability {
        return Some(Case::Capability);
    }
    if strength == BlockStrength::Callout {
        return Some(Case::Callout);
    }
    match owner.category {
        OwnerCategory::Rewall => return Some(Case::Rewall),
        OwnerCategory::WindowsFirewall => return Some(Case::WindowsFirewall),
        // Los tests de ReWALL no son reglas de ReWALL: se tratan como lo ajeno.
        OwnerCategory::RewallTests | OwnerCategory::Windows | OwnerCategory::ThirdParty => {}
    }
    if matches!(
        owner.state,
        InstallState::NotInstalled | InstallState::ProbablyNotInstalled
    ) {
        return Some(Case::Orphan);
    }
    // Sin la subcapa no se sabe si una regla de ReWALL podría ganarle.
    arbitration.map(|a| match a.rewall {
        RewallPosition::Above => Case::ForeignBelow,
        RewallPosition::Tie | RewallPosition::Below => Case::ForeignAboveOrTie,
    })
}

/// Filtros y subcapas de un proveedor, como hace `effective_provider`.
fn provider_objects(snapshot: &WfpSnapshot, key: &Key) -> (usize, usize) {
    let filters = snapshot
        .filters()
        .iter()
        .filter(|f| snapshot.effective_provider(f) == Some(key))
        .count();
    let sublayers = snapshot
        .sublayers()
        .iter()
        .filter(|s| s.provider_key.as_ref() == Some(key))
        .count();
    (filters, sublayers)
}

fn actions(
    case: Option<Case>,
    snapshot: &WfpSnapshot,
    filter: &Filter,
    provider: Option<&Provider>,
    owner: &OwnerStatus,
    arbitration: Option<&Arbitration>,
    app_id: Option<&str>,
) -> Vec<Action> {
    let rewall_wins = arbitration.is_some_and(|a| a.rewall == RewallPosition::Above);
    let hard_permit = |overrides: OwnerName| {
        app_id
            .filter(|a| !a.is_empty() && rewall_wins)
            .map(|a| Action::HardPermit {
                app_id: a.to_owned(),
                overrides,
            })
    };
    let mut actions = Vec::new();
    match case {
        Some(Case::WindowsFirewall) => {
            actions.extend(hard_permit(owner.name.clone()));
            actions.push(Action::ChangeFirewallRule {
                rule_name: filter.name.clone(),
            });
        }
        Some(Case::ForeignBelow) => actions.extend(hard_permit(owner.name.clone())),
        Some(Case::ForeignAboveOrTie) => actions.push(Action::AskOwner {
            owner_name: owner.name.clone(),
        }),
        Some(Case::Orphan) => {
            if let Some(provider) = provider {
                let (filters, sublayers) = provider_objects(snapshot, &provider.key);
                actions.push(Action::DeleteProviderObjects {
                    provider_key: provider.key.clone(),
                    provider_name: provider.name.clone(),
                    filters,
                    sublayers,
                });
            }
            actions.push(Action::DeleteFilter {
                filter_id: filter.filter_id,
                filter_key: filter.key.clone(),
                filter_name: filter.name.clone(),
            });
            actions.extend(hard_permit(owner.name.clone()));
        }
        Some(Case::Rewall) => actions.push(Action::EditRewallRule {
            filter_key: filter.key.clone(),
            filter_name: filter.name.clone(),
        }),
        Some(Case::FilterGone) => actions.push(Action::Retry),
        Some(Case::Callout | Case::Capability) | None => {}
    }
    actions
}

fn case_notes(
    case: Option<Case>,
    filter: &Filter,
    owner: &OwnerStatus,
    arbitration: Option<&Arbitration>,
) -> Vec<Note> {
    let mut notes = Vec::new();
    match case {
        Some(Case::Capability) => notes.push(Note::Capability),
        Some(Case::Callout) => notes.push(Note::Callout),
        Some(Case::ForeignBelow) => notes.push(Note::HardPermitOverrides {
            owner: owner.name.clone(),
        }),
        Some(Case::ForeignAboveOrTie)
            if arbitration.is_some_and(|a| a.rewall == RewallPosition::Tie) =>
        {
            notes.push(Note::TieWithRewall {
                weight: REWALL_SUBLAYER_WEIGHT,
            });
        }
        _ => {}
    }
    if owner.state == InstallState::Unknown
        && matches!(
            case,
            Some(Case::WindowsFirewall | Case::ForeignBelow | Case::ForeignAboveOrTie) | None
        )
    {
        notes.push(Note::OwnerUnknown {
            owner: owner.name.clone(),
        });
    }
    if case == Some(Case::Orphan) && filter.is_persistent() {
        notes.push(Note::PersistentOrphan);
    }
    if case.is_none() {
        notes.push(Note::CannotCompare);
    }
    notes
}
