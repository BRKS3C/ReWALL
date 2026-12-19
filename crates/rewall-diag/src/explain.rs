//! `explain_event`: explica un evento de descarte siguiendo los pasos 1–8 y 10 de `PLANS.md`,
//! "Pasos para explicar un evento". El paso 9 ("por qué otros sí") y la evaluación de las
//! condiciones son del simulador (prompt 08).

use std::cmp::Reverse;
use std::collections::HashSet;

use rewall_model::flags::{FILTER_FLAGS, provider as provider_flags};
use rewall_model::{
    ActionStrength, Filter, Key, NetEvent, NetEventKind, Provider, SubLayer, SystemProbe,
    WfpSnapshot, known_name, layer,
};

use crate::diagnosis::{
    Action, Arbitration, BlockStrength, Case, Connection, Diagnosis, FilterSummary, InstallState,
    LayerSummary, OwnerCategory, OwnerStatus, Program, ProviderSummary, RewallPosition,
    SubLayerSummary, Verdict,
};
use crate::owner;
use rewall_model::identity::REWALL_SUBLAYER_WEIGHT;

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
        filter_id: None,
        layer: None,
        filter: None,
        sublayer: None,
        provider: None,
        strength: None,
        arbitration: None,
        owner: None,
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
        NetEventKind::Other(kind) => {
            diagnosis.verdict = Verdict::Unknown;
            diagnosis.notes.push(format!(
                "El evento no es un descarte (tipo {kind}): no hay nada que explicar."
            ));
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
                notes.push(format!(
                    "La capa {id} del evento no está en la foto de WFP."
                ));
            }
            info
        }
        None => filter.and_then(|f| snapshot.layer(&f.layer_key)),
    };
    diagnosis.layer = layer_info.map(|l| layer_summary(l.layer_id, &l.key, &l.name));
    if let Some(layer) = &diagnosis.layer
        && layer.discard
    {
        notes.push(format!(
            "La capa {} es de descartes: solo ve lo que ya se descartó.",
            layer.name
        ));
    }

    let Some(filter) = filter else {
        if capability {
            diagnosis.strength = Some(BlockStrength::Capability);
            diagnosis.case = Some(Case::Capability);
            notes.push(capability_note());
        } else {
            diagnosis.case = Some(Case::FilterGone);
            diagnosis.actions.push(Action::Retry);
            notes.push(format!(
                "El filtro {filter_id} ya no existe: era de una sesión dinámica que ya se cerró o \
                 se borró después del descarte."
            ));
        }
        diagnosis.notes = notes;
        return diagnosis;
    };
    diagnosis.filter = Some(filter_summary(filter));
    if let Some(layer) = layer_info
        && layer.key != filter.layer_key
    {
        notes.push(format!(
            "El filtro {} está en otra capa ({}) que la del evento ({}).",
            filter.filter_id,
            layer_label(&filter.layer_key),
            layer_label(&layer.key)
        ));
    }

    // Paso 3: la subcapa.
    let sublayer = snapshot.sublayer(&filter.sublayer_key);
    if sublayer.is_none() {
        notes.push(format!(
            "La subcapa {} del filtro no está en la foto de WFP.",
            filter.sublayer_key
        ));
    }
    diagnosis.sublayer = sublayer.map(sublayer_summary);

    // Paso 4: el proveedor (el del filtro o, si no tiene, el de su subcapa).
    let provider_key = snapshot.effective_provider(filter);
    let provider = provider_key.and_then(|k| snapshot.provider(k));
    if let (Some(key), None) = (provider_key, provider) {
        notes.push(format!(
            "El proveedor {key} del filtro no está en la foto de WFP."
        ));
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
                notes.push(format!(
                    "La acción del filtro ({}) no es un bloqueo: el descarte lo decidió otra cosa.",
                    filter.action.action_type.name()
                ));
                BlockStrength::NotABlock
            }
        }
    };
    diagnosis.strength = Some(strength);

    // Pasos 6 y 7: el dueño y si sigue instalado.
    let owner = owner::assess(snapshot, filter, provider, probe);

    // Paso 8: dónde queda su subcapa.
    let arbitration = sublayer.map(|s| arbitration(snapshot, filter, s));

    // Caso y paso 10: lo que se puede hacer.
    let case = decide_case(capability, strength, &owner, arbitration.as_ref());
    diagnosis.actions = actions(
        case,
        snapshot,
        filter,
        provider,
        &owner,
        arbitration.as_ref(),
        event.app_id.as_deref(),
    );
    notes.extend(case_notes(case, filter, &owner, arbitration.as_ref()));

    diagnosis.case = case;
    diagnosis.owner = Some(owner);
    diagnosis.arbitration = arbitration;
    diagnosis.notes = notes;
    diagnosis
}

fn program_of(event: &NetEvent, probe: &dyn SystemProbe) -> Program {
    let nt_path = event.app_id.clone().filter(|p| !p.is_empty());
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
    Program {
        nt_path,
        path,
        exe_name,
        package_sid: event.package_sid.clone(),
    }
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
        OwnerCategory::Windows | OwnerCategory::ThirdParty => {}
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
    let hard_permit = |overrides: String| {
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

fn capability_note() -> String {
    "La app no declara en su manifiesto que necesite la red (capacidades de las apps de la \
     Store): Windows la bloquea y ReWALL no puede cambiarlo."
        .to_owned()
}

fn case_notes(
    case: Option<Case>,
    filter: &Filter,
    owner: &OwnerStatus,
    arbitration: Option<&Arbitration>,
) -> Vec<String> {
    let mut notes = Vec::new();
    match case {
        Some(Case::Capability) => notes.push(capability_note()),
        Some(Case::Callout) => notes.push(
            "Lo decide un driver (callout), que puede vetar incluso un permiso duro: ReWALL solo \
             puede explicarlo."
                .to_owned(),
        ),
        Some(Case::ForeignBelow) => notes.push(format!(
            "Un permiso duro de ReWALL anularía este bloqueo de {}: si es el kill switch de una \
             VPN, el programa saldría por fuera de ella.",
            owner.name
        )),
        Some(Case::ForeignAboveOrTie)
            if arbitration.is_some_and(|a| a.rewall == RewallPosition::Tie) =>
        {
            notes.push(format!(
                "La subcapa que bloquea pesa lo mismo que la de ReWALL \
                 ({REWALL_SUBLAYER_WEIGHT:#06X}): con un empate, Windows no garantiza cuál de \
                 las dos decide antes."
            ));
        }
        _ => {}
    }
    if owner.state == InstallState::Unknown
        && matches!(
            case,
            Some(Case::WindowsFirewall | Case::ForeignBelow | Case::ForeignAboveOrTie) | None
        )
    {
        notes.push(format!("No se sabe si {} sigue instalado.", owner.name));
    }
    if case == Some(Case::Orphan) && filter.is_persistent() {
        notes.push(
            "El filtro es persistente: Windows lo guarda y lo vuelve a aplicar en cada arranque, \
             aunque se desinstale el programa que lo creó."
                .to_owned(),
        );
    }
    if case.is_none() {
        notes.push(
            "No se puede saber si una regla de ReWALL podría ganarle: falta la subcapa del filtro."
                .to_owned(),
        );
    }
    notes
}
