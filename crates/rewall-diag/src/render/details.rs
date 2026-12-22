//! La sección "Detalles" del texto (`rewall why … --details`): lo que el resumen calla para que
//! se lea bien, pero hace falta para comprobarlo a mano con `netsh wfp show state`: claves,
//! identificadores, pesos, las pruebas del dueño una a una y, sin evento, lo que decide cada
//! subcapa de cada capa. Las frases están en `texts/details.rs`.

use rewall_model::Lang;

use super::{heading, list_item, row};
use crate::diagnosis::{Diagnosis, LayerSimulation};
use crate::texts::{Label, details as texts, owner};

pub(super) fn details(out: &mut String, lang: Lang, d: &Diagnosis) {
    heading(out, texts::heading(lang));

    if let Some(layer) = &d.layer {
        row(out, lang, Label::Layer, &[texts::layer(lang, layer)]);
    }
    if let Some(filter) = &d.filter {
        row(out, lang, Label::Filter, &texts::filter(lang, filter));
    } else if let Some(id) = d.filter_id {
        row(out, lang, Label::Filter, &[texts::filter_gone(lang, id)]);
    }
    if let Some(sublayer) = &d.sublayer {
        row(out, lang, Label::SubLayer, &texts::sublayer(lang, sublayer));
    }
    if let Some(provider) = &d.provider {
        row(out, lang, Label::Provider, &texts::provider(lang, provider));
    }
    if let Some(status) = &d.owner {
        row(out, lang, Label::Owner, &[owner::owner_line(lang, status)]);
        let proofs: Vec<String> = status
            .evidence
            .iter()
            .filter_map(|e| owner::evidence_phrase(lang, e))
            .collect();
        if !proofs.is_empty() {
            row(out, lang, Label::Evidence, &proofs);
        }
    }
    if let Some(a) = &d.arbitration
        && !a.heavier.is_empty()
    {
        let lines: Vec<String> = a.heavier.iter().map(|s| texts::heavier(lang, s)).collect();
        row(out, lang, Label::Heavier, &lines);
    }
    for simulation in &d.simulation {
        layer_details(out, lang, simulation);
    }
}

fn layer_details(out: &mut String, lang: Lang, s: &LayerSimulation) {
    out.push('\n');
    list_item(out, "·", &texts::layer_verdict(lang, s));
    list_item(out, " ", texts::sublayers_heading(lang));
    for sub in &s.sublayers {
        list_item(out, "   -", &texts::sublayer_result(lang, sub));
    }
    if s.overridden_count > 0 {
        list_item(out, " ", &texts::overridden(lang, s));
    }
    for group in &s.exceptions {
        list_item(out, " ", &texts::exception(lang, group));
    }
}
