//! La sección "Detalles" del texto (`rewall why … --details`): lo que el resumen calla para que
//! se lea bien, pero hace falta para comprobarlo a mano con `netsh wfp show state`: claves,
//! identificadores, pesos, las pruebas del dueño una a una y, sin evento, lo que decide cada
//! subcapa de cada capa.

use super::{
    INDENT, OwnerCategory, ProductKind, SubLayerDecision, evidence_phrase, list_item, row,
    weight_text,
};
use crate::diagnosis::{
    CategorySource, Diagnosis, ExceptionReason, FilterRef, LayerSimulation, OwnerStatus, Verdict,
};
use crate::simulate::field_name;

/// Como mucho se citan estos filtros de una lista (los que pierden, los ejemplos de una
/// excepción).
const MAX_LISTED: usize = 10;

pub(super) fn details(out: &mut String, d: &Diagnosis) {
    out.push('\n');
    out.push_str(INDENT);
    out.push_str("Detalles\n");

    if let Some(layer) = &d.layer {
        let discard = if layer.discard {
            ", que solo ve lo ya descartado"
        } else {
            ""
        };
        row(
            out,
            "Capa",
            &[format!("{} (id {}){discard}", layer.name, layer.layer_id)],
        );
    }
    if let Some(f) = &d.filter {
        let mut lines = vec![format!("«{}»", f.name)];
        lines.push(format!("id {} · clave {}", f.filter_id, f.key));
        let mut action = format!("acción {}", f.action);
        if let Some(callout) = &f.callout_key {
            action.push_str(&format!(" (callout {callout})"));
        }
        lines.push(format!(
            "{action} · peso efectivo {:#018X} (rango {})",
            f.effective_weight, f.weight_range
        ));
        if !f.flags.is_empty() {
            lines.push(format!("flags {}", f.flags));
        }
        let fields: Vec<String> = f.conditions.iter().map(|c| field_name(&c.field)).collect();
        lines.push(if fields.is_empty() {
            "sin condiciones: se aplica a todo el tráfico de su capa".to_owned()
        } else {
            format!("condiciones sobre {}", fields.join(", "))
        });
        if !f.description.trim().is_empty() {
            lines.push(format!("descripción: {}", f.description.trim()));
        }
        row(out, "Filtro", &lines);
    } else if let Some(id) = d.filter_id {
        row(
            out,
            "Filtro",
            &[format!("id {id}, que ya no está en el estado de WFP")],
        );
    }
    if let Some(s) = &d.sublayer {
        let mut lines = vec![format!(
            "«{}» · peso {} · clave {}",
            s.name,
            weight_text(s.weight),
            s.key
        )];
        if let Some(p) = &s.provider_key {
            lines.push(format!("de su proveedor {p}"));
        }
        row(out, "Subcapa", &lines);
    }
    if let Some(p) = &d.provider {
        let mut lines = vec![format!("«{}» · clave {}", p.name, p.key)];
        lines.push(match &p.service_name {
            Some(service) => format!("dice ser del servicio «{service}»"),
            None => "no dice de qué servicio es".to_owned(),
        });
        if p.persistent {
            lines.push("persistente: sigue ahí después de reiniciar".to_owned());
        }
        if p.from_sublayer {
            lines.push("el filtro no tiene proveedor: responde el de su subcapa".to_owned());
        }
        if !p.description.trim().is_empty() {
            lines.push(format!("descripción: {}", p.description.trim()));
        }
        row(out, "Proveedor", &lines);
    }
    if let Some(owner) = &d.owner {
        row(out, "Dueño", &[owner_line(owner)]);
        let proofs: Vec<String> = owner.evidence.iter().filter_map(evidence_phrase).collect();
        if !proofs.is_empty() {
            row(out, "Pruebas", &proofs);
        }
    }
    if let Some(a) = &d.arbitration
        && !a.heavier.is_empty()
    {
        let lines: Vec<String> = a
            .heavier
            .iter()
            .map(|s| format!("«{}», de peso {}", s.name, weight_text(s.weight)))
            .collect();
        row(out, "Más peso", &lines);
    }
    for simulation in &d.simulation {
        layer_details(out, simulation);
    }
}

/// "amwall: cortafuegos, por la tabla de proveedores conocidos".
fn owner_line(owner: &OwnerStatus) -> String {
    let what = match (owner.category, owner.kind) {
        (OwnerCategory::Rewall, _) => "ReWALL",
        (OwnerCategory::RewallTests, _) => "los tests de ReWALL",
        (OwnerCategory::WindowsFirewall, _) => "el Firewall de Windows",
        (OwnerCategory::Windows, _) => "un componente de Windows",
        (OwnerCategory::ThirdParty, Some(ProductKind::Firewall)) => "un cortafuegos",
        (OwnerCategory::ThirdParty, Some(ProductKind::Vpn)) => "un programa de VPN",
        (OwnerCategory::ThirdParty, Some(ProductKind::Antivirus)) => "un antivirus",
        (OwnerCategory::ThirdParty, _) => "un programa de otro fabricante",
    };
    let how = match &owner.identified_by {
        CategorySource::Table { key } => format!("por la tabla de proveedores conocidos ({key})"),
        CategorySource::BuiltIn => "por ser un objeto de Windows".to_owned(),
        CategorySource::Description { sublayer } => format!(
            "por su nombre y su descripción, los de un proveedor de Windows cuyo GUID cambia en \
             cada arranque, y porque todos sus filtros están en su subcapa de Windows ({sublayer})"
        ),
        CategorySource::Keyword { word } => format!("por la palabra «{word}» de su nombre"),
        CategorySource::Unknown => "sin pistas de qué es".to_owned(),
    };
    format!("{}: {what}, {how}", owner.name)
}

/// Lo que decide una subcapa, en pocas palabras.
fn decision_text(decision: SubLayerDecision) -> &'static str {
    match decision {
        SubLayerDecision::NoMatch => "ningún filtro coincide",
        SubLayerDecision::Permit { hard: true } => "permiso duro",
        SubLayerDecision::Permit { hard: false } => "permiso blando",
        SubLayerDecision::Block { hard: true } => "bloqueo duro",
        SubLayerDecision::Block { hard: false } => "bloqueo blando",
        SubLayerDecision::Driver => "lo decide un driver",
        SubLayerDecision::Depends => "empate de filtros que harían cosas distintas",
    }
}

fn filter_ref(f: &FilterRef) -> String {
    format!("«{}» (id {}, {})", f.name, f.filter_id, f.action)
}

fn layer_details(out: &mut String, s: &LayerSimulation) {
    out.push('\n');
    let verdict = match &s.decided_by {
        Some(f) => format!("{}: {}", super::verdict_word(s.verdict), filter_ref(f)),
        None => super::verdict_word(s.verdict).to_owned(),
    };
    list_item(out, "·", &format!("{}, {verdict}.", s.layer_name));
    list_item(out, " ", "Subcapas, de más a menos peso:");
    for sub in &s.sublayers {
        let weight = sub.weight.map_or_else(|| "¿peso?".to_owned(), weight_text);
        let mut text = format!("{weight} «{}»: {}", sub.name, decision_text(sub.decision));
        if let Some(f) = &sub.filter {
            text.push_str(&format!(", {}", filter_ref(f)));
        }
        if sub.doubtful_before > 0 {
            text.push_str("; ");
            text.push_str(&super::plural(
                sub.doubtful_before,
                "1 filtro dudoso antes o empatado",
                "{} filtros dudosos antes o empatados",
            ));
        }
        list_item(out, "   -", &text);
    }
    if s.overridden_count > 0 {
        let names: Vec<String> = s
            .overridden
            .iter()
            .take(MAX_LISTED)
            .map(filter_ref)
            .collect();
        let more = s.overridden_count.saturating_sub(names.len());
        let mut text = format!(
            "Gana a {} de menos peso en la misma subcapa: {}",
            super::plural(s.overridden_count, "1 filtro", "{} filtros"),
            names.join(", ")
        );
        if more > 0 {
            text.push_str(&format!(" y {more} más"));
        }
        list_item(out, " ", &text);
    }
    for group in &s.exceptions {
        let why = match &group.reason {
            ExceptionReason::Unknown { fields } => {
                format!("según {}", fields.join(", "))
            }
            ExceptionReason::SameWeight => "por un callout del mismo peso".to_owned(),
            ExceptionReason::Driver => "por un callout que puede decidir o no".to_owned(),
        };
        let names: Vec<String> = group
            .examples
            .iter()
            .take(MAX_LISTED)
            .map(filter_ref)
            .collect();
        let more = group.count.saturating_sub(names.len());
        let one = group.count == 1;
        let verb = match (group.verdict, one) {
            (Verdict::Permitted, true) => "daría paso",
            (Verdict::Permitted, false) => "darían paso",
            (Verdict::Blocked, true) => "bloquearía",
            (Verdict::Blocked, false) => "bloquearían",
            (_, true) => "lo dejaría sin decidir",
            (_, false) => "lo dejarían sin decidir",
        };
        let mut text = format!(
            "Excepción {why}: {} {verb}: {}",
            super::plural(group.count, "1 filtro", "{} filtros"),
            names.join(", ")
        );
        if more > 0 {
            text.push_str(&format!(" y {more} más"));
        }
        list_item(out, " ", &text);
    }
}
