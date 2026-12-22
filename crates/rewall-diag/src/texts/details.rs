//! La sección "Detalles".

use rewall_model::{Lang, tr};

use super::filters;
use super::summary::verdict_word;
use crate::diagnosis::{
    ExceptionGroup, ExceptionReason, FilterRef, FilterSummary, LayerSimulation, LayerSummary,
    ProviderSummary, SubLayerDecision, SubLayerResult, SubLayerSummary, Verdict,
};
use crate::simulate::field_name;

/// Como mucho se citan estos filtros de una lista (los que pierden, los ejemplos de una
/// excepción).
const MAX_LISTED: usize = 10;

pub(crate) fn heading(lang: Lang) -> &'static str {
    lang.pick("Detalles", "Details")
}

pub(crate) fn layer(lang: Lang, layer: &LayerSummary) -> String {
    let discard = if layer.discard {
        lang.pick(
            ", que solo ve lo ya descartado",
            ", which only sees what was already dropped",
        )
    } else {
        ""
    };
    format!("{} (id {}){discard}", layer.name, layer.layer_id)
}

fn description(lang: Lang, text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| tr!(lang, "descripción: {text}", "description: {text}"))
}

pub(crate) fn filter(lang: Lang, f: &FilterSummary) -> Vec<String> {
    let (name, id, key) = (&f.name, f.filter_id, &f.key);
    let mut lines = vec![
        tr!(lang, "«{name}»", "“{name}”"),
        tr!(lang, "id {id} · clave {key}", "id {id} · key {key}"),
    ];
    let callout = f
        .callout_key
        .as_ref()
        .map_or_else(String::new, |callout| format!(" (callout {callout})"));
    let (action, weight, range) = (&f.action, f.effective_weight, f.weight_range);
    lines.push(tr!(
        lang,
        "acción {action}{callout} · peso efectivo {weight:#018X} (rango {range})",
        "action {action}{callout} · effective weight {weight:#018X} (range {range})"
    ));
    if !f.flags.is_empty() {
        lines.push(format!("flags {}", f.flags));
    }
    let fields: Vec<String> = f.conditions.iter().map(|c| field_name(&c.field)).collect();
    lines.push(if fields.is_empty() {
        lang.pick(
            "sin condiciones: se aplica a todo el tráfico de su capa",
            "no conditions: it applies to all the traffic of its layer",
        )
        .to_owned()
    } else {
        let fields = fields.join(", ");
        tr!(lang, "condiciones sobre {fields}", "conditions on {fields}")
    });
    lines.extend(description(lang, &f.description));
    lines
}

/// Un filtro del que solo queda su identificador.
pub(crate) fn filter_gone(lang: Lang, id: u64) -> String {
    tr!(
        lang,
        "id {id}, que ya no está en el estado de WFP",
        "id {id}, which is no longer in the WFP state"
    )
}

pub(crate) fn sublayer(lang: Lang, s: &SubLayerSummary) -> Vec<String> {
    let (name, weight, key) = (&s.name, super::weight(s.weight), &s.key);
    let mut lines = vec![tr!(
        lang,
        "«{name}» · peso {weight} · clave {key}",
        "“{name}” · weight {weight} · key {key}"
    )];
    if let Some(provider) = &s.provider_key {
        lines.push(tr!(
            lang,
            "de su proveedor {provider}",
            "from its provider {provider}"
        ));
    }
    lines
}

pub(crate) fn provider(lang: Lang, p: &ProviderSummary) -> Vec<String> {
    let (name, key) = (&p.name, &p.key);
    let mut lines = vec![tr!(lang, "«{name}» · clave {key}", "“{name}” · key {key}")];
    lines.push(match &p.service_name {
        Some(service) => tr!(
            lang,
            "dice ser del servicio «{service}»",
            "it claims to belong to the service “{service}”"
        ),
        None => lang
            .pick(
                "no dice de qué servicio es",
                "it does not say which service it belongs to",
            )
            .to_owned(),
    });
    if p.persistent {
        lines.push(
            lang.pick(
                "persistente: sigue ahí después de reiniciar",
                "persistent: it is still there after a restart",
            )
            .to_owned(),
        );
    }
    if p.from_sublayer {
        lines.push(
            lang.pick(
                "el filtro no tiene proveedor: responde el de su subcapa",
                "the filter has no provider: the one of its sublayer answers for it",
            )
            .to_owned(),
        );
    }
    lines.extend(description(lang, &p.description));
    lines
}

/// Una subcapa de más peso.
pub(crate) fn heavier(lang: Lang, s: &SubLayerSummary) -> String {
    let (name, weight) = (&s.name, super::weight(s.weight));
    tr!(
        lang,
        "«{name}», de peso {weight}",
        "“{name}”, with weight {weight}"
    )
}

/// Lo que decide una subcapa, en pocas palabras.
fn decision(lang: Lang, decision: SubLayerDecision) -> &'static str {
    match decision {
        SubLayerDecision::NoMatch => lang.pick("ningún filtro coincide", "no filter matches"),
        SubLayerDecision::Permit { hard: true } => lang.pick("permiso duro", "hard permit"),
        SubLayerDecision::Permit { hard: false } => lang.pick("permiso blando", "soft permit"),
        SubLayerDecision::Block { hard: true } => lang.pick("bloqueo duro", "hard block"),
        SubLayerDecision::Block { hard: false } => lang.pick("bloqueo blando", "soft block"),
        SubLayerDecision::Driver => lang.pick("lo decide un driver", "a driver decides"),
        SubLayerDecision::Depends => lang.pick(
            "empate de filtros que harían cosas distintas",
            "tie between filters that would do different things",
        ),
    }
}

fn filter_ref(lang: Lang, f: &FilterRef) -> String {
    let (name, id, action) = (&f.name, f.filter_id, &f.action);
    tr!(
        lang,
        "«{name}» (id {id}, {action})",
        "“{name}” (id {id}, {action})"
    )
}

/// Los primeros filtros de una lista de `total`, y cuántos faltan.
fn listed(lang: Lang, list: &[FilterRef], total: usize) -> String {
    let names: Vec<String> = list
        .iter()
        .take(MAX_LISTED)
        .map(|f| filter_ref(lang, f))
        .collect();
    let (more, names) = (total.saturating_sub(names.len()), names.join(", "));
    if more == 0 {
        names
    } else {
        tr!(lang, "{names} y {more} más", "{names} and {more} more")
    }
}

/// El veredicto de una capa simulada.
pub(crate) fn layer_verdict(lang: Lang, s: &LayerSimulation) -> String {
    let verdict = verdict_word(lang, s.verdict);
    match &s.decided_by {
        Some(f) => format!("{}, {verdict}: {}.", s.layer_name, filter_ref(lang, f)),
        None => format!("{}, {verdict}.", s.layer_name),
    }
}

pub(crate) fn sublayers_heading(lang: Lang) -> &'static str {
    lang.pick(
        "Subcapas, de más a menos peso:",
        "Sublayers, from highest to lowest weight:",
    )
}

/// Lo que decide una subcapa de una capa simulada.
pub(crate) fn sublayer_result(lang: Lang, s: &SubLayerResult) -> String {
    let weight = s
        .weight
        .map_or_else(|| lang.pick("¿peso?", "weight?").to_owned(), super::weight);
    let (name, decision) = (&s.name, decision(lang, s.decision));
    let mut text = tr!(
        lang,
        "{weight} «{name}»: {decision}",
        "{weight} “{name}”: {decision}"
    );
    if let Some(f) = &s.filter {
        text.push_str(&format!(", {}", filter_ref(lang, f)));
    }
    match s.doubtful_before {
        0 => {}
        1 => text.push_str(lang.pick(
            "; 1 filtro dudoso antes o empatado",
            "; 1 doubtful filter before it or tied with it",
        )),
        n => text.push_str(&tr!(
            lang,
            "; {n} filtros dudosos antes o empatados",
            "; {n} doubtful filters before it or tied with it"
        )),
    }
    text
}

/// Los filtros a los que gana el que decide la capa.
pub(crate) fn overridden(lang: Lang, s: &LayerSimulation) -> String {
    let count = filters(lang, s.overridden_count);
    let names = listed(lang, &s.overridden, s.overridden_count);
    tr!(
        lang,
        "Gana a {count} de menos peso en la misma subcapa: {names}",
        "It beats {count} with a lower weight in the same sublayer: {names}"
    )
}

pub(crate) fn exception(lang: Lang, group: &ExceptionGroup) -> String {
    let why = match &group.reason {
        ExceptionReason::Unknown { fields } => {
            let fields = fields.join(", ");
            tr!(lang, "según {fields}", "depending on {fields}")
        }
        ExceptionReason::SameWeight => lang
            .pick(
                "por un callout del mismo peso",
                "because of a callout with the same weight",
            )
            .to_owned(),
        ExceptionReason::Driver => lang
            .pick(
                "por un callout que puede decidir o no",
                "because of a callout that may or may not decide",
            )
            .to_owned(),
    };
    let one = group.count == 1;
    let effect = match group.verdict {
        Verdict::Permitted => lang.pick(
            if one { "daría paso" } else { "darían paso" },
            "would let it through",
        ),
        Verdict::Blocked => lang.pick(
            if one { "bloquearía" } else { "bloquearían" },
            "would block it",
        ),
        _ => lang.pick(
            if one {
                "lo dejaría sin decidir"
            } else {
                "lo dejarían sin decidir"
            },
            "would leave it undecided",
        ),
    };
    let count = filters(lang, group.count);
    let names = listed(lang, &group.examples, group.count);
    tr!(
        lang,
        "Excepción {why}: {count} {effect}: {names}",
        "Exception {why}: {count} {effect}: {names}"
    )
}
