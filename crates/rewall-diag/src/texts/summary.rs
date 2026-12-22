//! Lo que se lee primero: el titular, las filas y "Qué se puede hacer".

use std::net::IpAddr;

use rewall_model::{Direction, Lang, Signature, known_name, tr};

use super::owner::{evidence_text, of_owner, state};
use super::{filters, join, sublayers, weight};
use crate::diagnosis::{
    Action, Arbitration, BlockStrength, Case, Connection, Diagnosis, ExceptionGroup,
    ExceptionReason, FilterRef, IdentityStatus, InstallState, LayerSimulation, OthersAllowed,
    OwnerCategory, RewallPosition, SubLayerDecision, SubLayerSummary, Verdict,
};
use crate::query::Query;

/// Cuántos nombres se citan en el texto (excepciones y "Otros sí").
const EXAMPLES: usize = 3;

pub(crate) fn nothing_to_explain(lang: Lang) -> &'static str {
    lang.pick("No hay nada que explicar.", "There is nothing to explain.")
}

pub(crate) fn what_to_do_heading(lang: Lang) -> &'static str {
    lang.pick("Qué se puede hacer", "What you can do")
}

pub(crate) fn notes_heading(lang: Lang) -> &'static str {
    lang.pick("Notas", "Notes")
}

/// `java.exe no tiene internet.`
pub(crate) fn headline(lang: Lang, verdict: Verdict, inbound: bool, who: &str) -> String {
    match (verdict, inbound) {
        (Verdict::Permitted, true) => tr!(
            lang,
            "{who} puede recibir conexiones.",
            "{who} can receive connections."
        ),
        (Verdict::Permitted, false) => {
            tr!(lang, "{who} tiene internet.", "{who} has internet access.")
        }
        (Verdict::Depends, true) => tr!(
            lang,
            "No se puede asegurar si {who} puede recibir conexiones.",
            "There is no way to be sure whether {who} can receive connections."
        ),
        (Verdict::Depends, false) => tr!(
            lang,
            "No se puede asegurar si {who} tiene internet.",
            "There is no way to be sure whether {who} has internet access."
        ),
        (_, true) => tr!(
            lang,
            "{who} no puede recibir conexiones.",
            "{who} cannot receive connections."
        ),
        (_, false) => tr!(
            lang,
            "{who} no tiene internet.",
            "{who} has no internet access."
        ),
    }
}

/// Un programa sin nombre de ejecutable.
pub(crate) fn unnamed_program(lang: Lang, store_app: bool) -> &'static str {
    if store_app {
        lang.pick("Una app de la Store", "A Store app")
    } else {
        lang.pick("Un programa sin identificar", "An unidentified program")
    }
}

/// Lo que se dice debajo de la ruta si no se sabe quién hizo el programa.
pub(crate) fn unknown_identity(lang: Lang, identity: &IdentityStatus) -> Option<String> {
    match identity {
        IdentityStatus::Known(_) => None,
        IdentityStatus::Missing => Some(
            lang.pick(
                "El archivo ya no existe en esa ruta.",
                "The file no longer exists at that path.",
            )
            .to_owned(),
        ),
        IdentityStatus::Unknown { reason } => {
            let reason = reason.text(lang);
            let reason = reason.trim_end_matches('.');
            Some(tr!(
                lang,
                "No se sabe quién lo hizo ni quién lo firma: {reason}.",
                "It is not known who made it or who signed it: {reason}."
            ))
        }
    }
}

pub(crate) fn store_app(lang: Lang, sid: &str) -> String {
    tr!(lang, "app de la Store ({sid})", "Store app ({sid})")
}

/// La firma, para el paréntesis de la fila "Programa". Si el firmante es el mismo editor, basta
/// con "firmado".
pub(crate) fn signature(lang: Lang, signature: &Signature, company: Option<&str>) -> String {
    let named = |signer: &Option<String>| {
        signer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    match signature {
        Signature::Valid { signer, .. } => match named(signer) {
            Some(signer) if !company.is_some_and(|c| c.eq_ignore_ascii_case(&signer)) => {
                tr!(lang, "firmado por {signer}", "signed by {signer}")
            }
            _ => lang.pick("firmado", "signed").to_owned(),
        },
        Signature::Invalid { signer, reason, .. } => {
            let reason = reason.text(lang);
            match named(signer) {
                Some(signer) => tr!(
                    lang,
                    "firmado por {signer}, pero la firma NO es válida: {reason}",
                    "signed by {signer}, but the signature is NOT valid: {reason}"
                ),
                None => tr!(
                    lang,
                    "la firma NO es válida: {reason}",
                    "the signature is NOT valid: {reason}"
                ),
            }
        }
        Signature::Unsigned {
            catalog_checked: true,
        } => lang.pick("sin firma", "not signed").to_owned(),
        Signature::Unsigned {
            catalog_checked: false,
        } => lang
            .pick("sin firma incrustada", "no embedded signature")
            .to_owned(),
        Signature::Unknown { .. } => lang
            .pick(
                "no se pudo comprobar su firma",
                "its signature could not be checked",
            )
            .to_owned(),
    }
}

fn protocol(lang: Lang, protocol: u8) -> String {
    match protocol {
        1 => "ICMP".to_owned(),
        6 => "TCP".to_owned(),
        17 => "UDP".to_owned(),
        58 => "ICMPv6".to_owned(),
        other => tr!(lang, "protocolo {other}", "protocol {other}"),
    }
}

/// `saliente por TCP a 192.0.2.1:443` / `outbound TCP to 192.0.2.1:443`.
fn traffic(
    lang: Lang,
    direction: Option<Direction>,
    ip_protocol: Option<u8>,
    remote: Option<&str>,
) -> String {
    let (kind, preposition) = match direction {
        Some(Direction::Inbound) => (lang.pick("entrante", "inbound"), lang.pick("desde", "from")),
        Some(Direction::Outbound) => (lang.pick("saliente", "outbound"), lang.pick("a", "to")),
        _ => (
            lang.pick("de dirección desconocida", "unknown-direction"),
            lang.pick("con", "with"),
        ),
    };
    let mut text = match ip_protocol.map(|p| protocol(lang, p)) {
        Some(protocol) => tr!(lang, "{kind} por {protocol}", "{kind} {protocol}"),
        None => tr!(lang, "{kind}", "{kind} traffic"),
    };
    if let Some(remote) = remote {
        text.push_str(&format!(" {preposition} {remote}"));
    }
    text
}

fn address(addr: IpAddr, port: Option<u16>) -> String {
    match (addr, port) {
        (IpAddr::V4(a), Some(port)) => format!("{a}:{port}"),
        (IpAddr::V6(a), Some(port)) => format!("[{a}]:{port}"),
        (a, None) => a.to_string(),
    }
}

/// `saliente por TCP a 192.0.2.1:443, el 2026-12-18 16:56:54 UTC`.
pub(crate) fn connection(lang: Lang, c: &Connection) -> String {
    let remote = c.remote_addr.map(|a| address(a, c.remote_port));
    let traffic = traffic(lang, c.direction, c.ip_protocol, remote.as_deref());
    let time = c.time;
    tr!(lang, "{traffic}, el {time}", "{traffic}, on {time}")
}

/// `saliente por TCP a cualquier dirección. Sin evento: …`.
pub(crate) fn query(lang: Lang, q: &Query) -> String {
    let remote = match (q.remote_addr, q.remote_port) {
        (Some(addr), port) => address(addr, port),
        (None, Some(port)) => tr!(
            lang,
            "cualquier dirección, puerto {port}",
            "any address, port {port}"
        ),
        (None, None) => lang.pick("cualquier dirección", "any address").to_owned(),
    };
    let traffic = traffic(lang, q.direction, q.ip_protocol, Some(&remote));
    tr!(
        lang,
        "{traffic}. Sin evento: ReWALL lo deduce de las reglas de WFP.",
        "{traffic}. No event: ReWALL works it out from the WFP rules."
    )
}

/// `IPv4 e IPv6`.
pub(crate) fn ip_versions(lang: Lang, labels: &[&str]) -> String {
    match labels {
        [rest @ .., last] if !rest.is_empty() => {
            let rest = rest.join(", ");
            tr!(lang, "{rest} e {last}", "{rest} and {last}")
        }
        _ => labels.concat(),
    }
}

fn is_callout(filter: &FilterRef) -> bool {
    filter.action.contains("CALLOUT")
}

pub(crate) fn verdict_word(lang: Lang, verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Permitted => lang.pick("permitido", "allowed"),
        Verdict::Blocked => lang.pick("bloqueado", "blocked"),
        Verdict::Depends => lang.pick("depende", "depends"),
        Verdict::Unknown => lang.pick("no se sabe", "unknown"),
    }
}

/// El veredicto de una capa, detrás de `IPv4`.
pub(crate) fn layer_result(lang: Lang, s: &LayerSimulation) -> String {
    match (s.verdict, &s.decided_by) {
        (Verdict::Blocked, Some(f)) => {
            let name = &f.name;
            tr!(lang, ": bloqueado por «{name}».", ": blocked by “{name}”.")
        }
        (Verdict::Permitted, Some(f)) => {
            let name = &f.name;
            tr!(lang, ": permitido por «{name}».", ": allowed by “{name}”.")
        }
        (Verdict::Permitted, None) => lang
            .pick(
                ": permitido (ningún filtro lo para).",
                ": allowed (no filter stops it).",
            )
            .to_owned(),
        (Verdict::Depends, Some(f)) if is_callout(f) => {
            let name = &f.name;
            tr!(
                lang,
                ": depende del driver de «{name}».",
                ": it depends on the driver of “{name}”."
            )
        }
        (Verdict::Depends, Some(f)) => {
            let name = &f.name;
            tr!(
                lang,
                ": depende: «{name}» y otro filtro del mismo peso harían cosas distintas.",
                ": it depends: “{name}” and another filter with the same weight would do different \
                 things."
            )
        }
        (verdict, _) => format!(": {}.", verdict_word(lang, verdict)),
    }
}

/// Fila "Lo permite".
pub(crate) fn allowed_by(lang: Lang, d: &Diagnosis) -> String {
    let Some(filter) = &d.filter else {
        return lang
            .pick(
                "ningún filtro: Windows deja pasar lo que ninguna regla bloquea.",
                "no filter: Windows lets through whatever no rule blocks.",
            )
            .to_owned();
    };
    let name = &filter.name;
    let of = d.provider.as_ref().map_or_else(String::new, |p| {
        let provider = &p.name;
        tr!(lang, ", de {provider}", ", from {provider}")
    });
    let place = d.sublayer.as_ref().map_or_else(String::new, |s| {
        let (name, weight) = (&s.name, weight(s.weight));
        tr!(
            lang,
            ", en la subcapa «{name}» (peso {weight})",
            ", in the sublayer “{name}” (weight {weight})"
        )
    });
    tr!(
        lang,
        "el filtro «{name}»{of}{place}.",
        "the filter “{name}”{of}{place}."
    )
}

/// Fila "Por qué gana" de un programa con paso: a qué bloqueo le gana el permiso y si es duro.
pub(crate) fn why_it_passes(lang: Lang, simulation: &LayerSimulation) -> Option<String> {
    let filter = simulation.decided_by.as_ref()?;
    let winner = &filter.name;
    let mut text = lang
        .pick(
            "Windows consulta los filtros de cada subcapa de más a menos peso y se queda con el \
             primero que coincide.",
            "Windows checks the filters of each sublayer from highest to lowest weight and goes \
             with the first one that matches.",
        )
        .to_owned();
    match simulation.overridden.as_slice() {
        [] => text.push_str(&tr!(
            lang,
            " «{winner}» es el primero que coincide en la suya.",
            " “{winner}” is the first one that matches in its own."
        )),
        [first, ..] => {
            let loser = &first.name;
            let others = simulation.overridden_count.saturating_sub(1);
            text.push_str(&match others {
                0 => tr!(
                    lang,
                    " «{winner}» pesa más que «{loser}», que lo habría bloqueado, así que decide \
                     antes.",
                    " “{winner}” weighs more than “{loser}”, which would have blocked it, so it \
                     decides first."
                ),
                1 => tr!(
                    lang,
                    " «{winner}» pesa más que «{loser}» y otro filtro, que lo habrían bloqueado, \
                     así que decide antes.",
                    " “{winner}” weighs more than “{loser}” and another filter, which would have \
                     blocked it, so it decides first."
                ),
                _ => tr!(
                    lang,
                    " «{winner}» pesa más que «{loser}» y otros {others} filtros, que lo habrían \
                     bloqueado, así que decide antes.",
                    " “{winner}” weighs more than “{loser}” and {others} other filters, which would \
                     have blocked it, so it decides first."
                ),
            });
        }
    }
    let decision = simulation
        .sublayers
        .iter()
        .find(|s| s.filter.as_ref().map(|f| f.filter_id) == Some(filter.filter_id))
        .map(|s| s.decision);
    match decision {
        Some(SubLayerDecision::Permit { hard: true }) => text.push_str(lang.pick(
            " Es un permiso duro: ninguna subcapa con menos peso puede bloquearlo, salvo el veto \
             de un driver.",
            " It is a hard permit: no sublayer with a lower weight can block it, except by a \
             driver's veto.",
        )),
        Some(SubLayerDecision::Permit { hard: false }) => text.push_str(lang.pick(
            " Es un permiso blando: una subcapa con menos peso podría bloquearlo, pero ninguna lo \
             hace.",
            " It is a soft permit: a sublayer with a lower weight could block it, but none does.",
        )),
        _ => {}
    }
    Some(text)
}

/// Fila "Lo decide" de un veredicto que depende.
pub(crate) fn pending(lang: Lang, simulation: Option<&LayerSimulation>) -> String {
    match simulation.and_then(|s| s.decided_by.as_ref()) {
        Some(f) => {
            let (name, sublayer) = (&f.name, &f.sublayer);
            if is_callout(f) {
                tr!(
                    lang,
                    "el driver del filtro «{name}» (un callout, en la subcapa «{sublayer}»): \
                     ReWALL no puede saber sin probar si lo deja pasar.",
                    "the driver of the filter “{name}” (a callout, in the sublayer “{sublayer}”): \
                     ReWALL cannot know without trying whether it lets it through."
                )
            } else {
                tr!(
                    lang,
                    "el filtro «{name}» y otro del mismo peso de la subcapa «{sublayer}» harían \
                     cosas distintas, y Windows no documenta cuál consulta antes.",
                    "the filter “{name}” and another one with the same weight in the sublayer \
                     “{sublayer}” would do different things, and Windows does not document which \
                     one it checks first."
                )
            }
        }
        None => lang
            .pick(
                "algo que ReWALL no puede saber sin probar la conexión.",
                "something ReWALL cannot know without trying the connection.",
            )
            .to_owned(),
    }
}

/// Fila "Otros sí" (paso 9).
pub(crate) fn others(lang: Lang, others: &OthersAllowed, program: &str, inbound: bool) -> String {
    let own = match others.own {
        0 => tr!(
            lang,
            "Ninguno es para {program}.",
            "None of them is for {program}."
        ),
        1 => tr!(
            lang,
            "Hay uno para {program}, pero no sirve para esta conexión.",
            "There is one for {program}, but it does not apply to this connection."
        ),
        n => tr!(
            lang,
            "Hay {n} para {program}, pero no sirven para esta conexión.",
            "There are {n} for {program}, but they do not apply to this connection."
        ),
    };
    if others.programs == 0 {
        return own;
    }
    let mut examples: Vec<String> = others.examples.iter().take(EXAMPLES).cloned().collect();
    if others.programs > examples.len()
        && let Some(last) = examples.last_mut()
    {
        last.push('…');
    }
    let examples = examples.join(", ");
    let who = match others.programs {
        1 => lang.pick("otro programa", "another program").to_owned(),
        n => tr!(lang, "otros {n} programas", "{n} other programs"),
    };
    let can = if inbound {
        lang.pick("pueden recibir conexiones", "can receive connections")
    } else {
        lang.pick("tienen internet", "do have internet access")
    };
    tr!(
        lang,
        "En la misma subcapa hay permisos con más peso que este bloqueo para {who} ({examples}): \
         por eso esos sí {can}. {own}",
        "In the same sublayer there are permits with a higher weight than this block for {who} \
         ({examples}): that is why those {can}. {own}"
    )
}

/// "según el destino", "según el usuario o el servicio que lo ejecute"…
fn exception_reason(lang: Lang, reason: &ExceptionReason) -> String {
    match reason {
        ExceptionReason::SameWeight => lang
            .pick(
                "si Windows consulta antes un filtro del mismo peso",
                "if Windows first checks a filter with the same weight",
            )
            .to_owned(),
        ExceptionReason::Driver => lang
            .pick("si interviene un driver", "if a driver steps in")
            .to_owned(),
        ExceptionReason::Unknown { fields } => {
            let mut parts: Vec<String> = Vec::new();
            let mut add = |part: String| {
                if !parts.contains(&part) {
                    parts.push(part);
                }
            };
            let mut others: Vec<&str> = Vec::new();
            for field in fields {
                match field.as_str() {
                    f if f.starts_with("IP_REMOTE_") => {
                        add(lang.pick("el destino", "the destination").to_owned());
                    }
                    f if f.starts_with("IP_LOCAL_ADDRESS") || f == "IP_LOCAL_PORT" => add(lang
                        .pick(
                            "la dirección o el puerto local",
                            "the local address or port",
                        )
                        .to_owned()),
                    "ALE_USER_ID" => add(lang
                        .pick(
                            "el usuario o el servicio que lo ejecute",
                            "the user or service that runs it",
                        )
                        .to_owned()),
                    "ALE_APP_ID" => add(lang
                        .pick(
                            "cómo escriba Windows las letras no ASCII de su ruta",
                            "how Windows writes the non-ASCII letters of its path",
                        )
                        .to_owned()),
                    f => others.push(f),
                }
            }
            if !others.is_empty() {
                let others = others.join(", ");
                add(tr!(
                    lang,
                    "otros datos que ReWALL aún no evalúa ({others})",
                    "other data that ReWALL does not evaluate yet ({others})"
                ));
            }
            let parts = join(lang, &parts);
            tr!(lang, "según {parts}", "depending on {parts}")
        }
    }
}

/// Un grupo de excepciones, detrás de `IPv4`.
pub(crate) fn exception(lang: Lang, e: &ExceptionGroup) -> String {
    let one = e.count == 1;
    let effect = match e.verdict {
        Verdict::Permitted => lang.pick(
            if one {
                "le daría paso"
            } else {
                "le darían paso"
            },
            "would let it through",
        ),
        Verdict::Blocked => lang.pick(
            if one {
                "lo bloquearía"
            } else {
                "lo bloquearían"
            },
            "would block it",
        ),
        _ if e.examples.iter().any(is_callout) => lang.pick(
            if one {
                "dejaría el resultado en manos de un driver"
            } else {
                "dejarían el resultado en manos de un driver"
            },
            "would leave the outcome up to a driver",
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
    let mut names: Vec<String> = Vec::new();
    for f in &e.examples {
        let name = &f.name;
        let name = tr!(lang, "«{name}»", "“{name}”");
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names.truncate(EXAMPLES - 1);
    let more = if e.count > names.len() { "…" } else { "" };
    format!(
        ", {}: {} {effect} ({}{more}).",
        exception_reason(lang, &e.reason),
        filters(lang, e.count),
        names.join(", ")
    )
}

/// Fila "Lo bloquea".
pub(crate) fn blocked_by(lang: Lang, d: &Diagnosis) -> String {
    let filter = d.filter.as_ref();
    let name = filter.map_or("", |f| f.name.as_str());
    match (d.case, filter, d.owner.as_ref()) {
        (Some(Case::Capability), _, _) => lang
            .pick(
                "Windows, porque la app no declara que necesite la red.",
                "Windows, because the app does not declare that it needs the network.",
            )
            .to_owned(),
        (Some(Case::FilterGone), _, _) | (_, None, _) => match d.filter_id {
            Some(id) => tr!(
                lang,
                "un filtro que ya no existe (identificador {id}).",
                "a filter that no longer exists (identifier {id})."
            ),
            None => lang
                .pick(
                    "un filtro que ya no existe.",
                    "a filter that no longer exists.",
                )
                .to_owned(),
        },
        (Some(Case::WindowsFirewall), _, _) => tr!(
            lang,
            "la regla «{name}» del Firewall de Windows.",
            "the Windows Firewall rule “{name}”."
        ),
        (Some(Case::Rewall), _, _) => tr!(
            lang,
            "una regla de ReWALL: «{name}».",
            "a ReWALL rule: “{name}”."
        ),
        (Some(Case::Callout), Some(f), owner) => {
            let callout = f.callout_key.as_ref().map_or_else(String::new, |key| {
                match key.guid().and_then(known_name) {
                    Some(known) => tr!(lang, " «{known}»", " “{known}”"),
                    None => format!(" {key}"),
                }
            });
            let of = owner.map_or_else(String::new, |o| {
                let owner = o.name.text(lang);
                tr!(lang, ", de {owner}", ", from {owner}")
            });
            tr!(
                lang,
                "el filtro «{name}»{of}, que pasa la decisión a un driver (callout{callout}).",
                "the filter “{name}”{of}, which hands the decision over to a driver \
                 (callout{callout})."
            )
        }
        (_, Some(_), Some(owner)) if owner.category == OwnerCategory::Windows => {
            let owner = owner.name.text(lang);
            tr!(
                lang,
                "el filtro «{name}», de un componente de Windows ({owner}).",
                "the filter “{name}”, from a Windows component ({owner})."
            )
        }
        (_, Some(_), Some(owner)) if owner.category == OwnerCategory::RewallTests => tr!(
            lang,
            "el filtro «{name}», de los tests de ReWALL: es de una prueba en curso, y Windows lo \
             borra cuando acaba.",
            "the filter “{name}”, from the ReWALL tests: it belongs to a test in progress, and \
             Windows deletes it when the test ends."
        ),
        (case, Some(_), Some(owner)) => {
            let evidence = evidence_text(lang, owner);
            let evidence = if evidence.is_empty() {
                String::new()
            } else {
                format!(" ({evidence})")
            };
            let end = match (case, owner.state) {
                (Some(Case::Orphan), InstallState::NotInstalled) => lang.pick(
                    ": es un resto que dejó al desinstalarse.",
                    ": it is a leftover from when it was uninstalled.",
                ),
                (Some(Case::Orphan), _) => lang.pick(
                    ": parece un resto que dejó al desinstalarse.",
                    ": it looks like a leftover from when it was uninstalled.",
                ),
                _ => ".",
            };
            let (of, state) = (of_owner(lang, owner), state(lang, owner.state));
            tr!(
                lang,
                "el filtro «{name}», {of}, {state}{evidence}{end}",
                "the filter “{name}”, {of}, {state}{evidence}{end}"
            )
        }
        (_, Some(_), None) => tr!(lang, "el filtro «{name}».", "the filter “{name}”."),
    }
}

/// Fila "Por qué gana" de un bloqueo.
pub(crate) fn why_it_wins(
    lang: Lang,
    strength: BlockStrength,
    sublayer: &SubLayerSummary,
    arbitration: Option<&Arbitration>,
) -> Option<String> {
    let (name, own_weight) = (&sublayer.name, weight(sublayer.weight));
    let place = tr!(
        lang,
        "la subcapa «{name}», de peso {own_weight}",
        "the sublayer “{name}”, with weight {own_weight}"
    );
    match strength {
        BlockStrength::Hard => {
            let above = arbitration
                .and_then(|a| a.top_windows.as_ref())
                .filter(|top| sublayer.weight > top.weight)
                .map_or_else(String::new, |top| {
                    let top = weight(top.weight);
                    tr!(
                        lang,
                        ", por encima de todas las de Windows (la más alta pesa {top})",
                        ", above all the Windows ones (the highest weighs {top})"
                    )
                });
            let mut text = tr!(
                lang,
                "Windows consulta los grupos de filtros (subcapas) de más a menos peso, y un \
                 bloqueo duro como este no lo puede anular ningún grupo con menos peso. Este \
                 filtro está en {place}{above}: ningún filtro con menos peso, sea de otro \
                 cortafuegos o de Windows, puede darle paso.",
                "Windows checks the groups of filters (sublayers) from highest to lowest weight, \
                 and no group with a lower weight can override a hard block like this one. This \
                 filter is in {place}{above}: no filter with a lower weight, whether from another \
                 firewall or from Windows, can let it through."
            );
            match arbitration.map_or(0, |a| a.heavier.len()) {
                0 => {}
                1 => text.push_str(lang.pick(
                    " La subcapa con más peso que actúa aquí no le dio un permiso duro.",
                    " The sublayer with a higher weight that acts here did not give it a hard \
                     permit.",
                )),
                n => text.push_str(&tr!(
                    lang,
                    " Las {n} subcapas con más peso que actúan aquí no le dieron un permiso duro.",
                    " The {n} sublayers with a higher weight that act here did not give it a hard \
                     permit."
                )),
            }
            Some(text)
        }
        BlockStrength::Callout => Some(tr!(
            lang,
            "el filtro está en {place} y deja la decisión a un driver, que puede bloquear incluso \
             lo que otra regla permita con un permiso duro.",
            "the filter is in {place}, and it leaves the decision to a driver, which can block even \
             what another rule allows with a hard permit."
        )),
        BlockStrength::NotABlock => Some(tr!(
            lang,
            "el filtro está en {place}, pero no es un bloqueo: ReWALL no sabe por qué se descartó.",
            "the filter is in {place}, but it is not a block: ReWALL does not know why the \
             connection was dropped."
        )),
        BlockStrength::Capability => None,
    }
}

/// Fila "ReWALL": si una regla suya podría ganar.
pub(crate) fn rewall(lang: Lang, arbitration: &Arbitration) -> String {
    let own = weight(arbitration.rewall_weight);
    match arbitration.rewall {
        RewallPosition::Above => tr!(
            lang,
            "pondrá sus permisos en una subcapa de peso {own}, más que esta, así que un permiso \
             duro de ReWALL sí podría ganarle.",
            "will put its permits in a sublayer with weight {own}, higher than this one, so a hard \
             permit from ReWALL could override it."
        ),
        RewallPosition::Tie => tr!(
            lang,
            "su subcapa pesa también {own}. Con un empate, Windows no garantiza cuál de las dos \
             decide antes, así que ninguna regla de ReWALL puede asegurar que le gane.",
            "its sublayer also weighs {own}. With a tie, Windows does not guarantee which of the \
             two decides first, so no ReWALL rule can be sure to override it."
        ),
        RewallPosition::Below => tr!(
            lang,
            "su subcapa pesa {own}, menos que esta: ninguna regla de ReWALL puede ganarle.",
            "its sublayer weighs {own}, less than this one: no ReWALL rule can override it."
        ),
    }
}

/// Lo que se dice si no hay ninguna acción.
pub(crate) fn no_action(lang: Lang, verdict: Verdict, case: Option<Case>) -> &'static str {
    match (verdict, case) {
        (Verdict::Permitted, _) => {
            lang.pick("Nada: ya tiene paso.", "Nothing: it already has access.")
        }
        (Verdict::Depends, _) => lang.pick(
            "Probar la conexión: si se bloquea, ReWALL lo explicará con el evento del descarte.",
            "Try the connection: if it gets blocked, ReWALL will explain it from the drop event.",
        ),
        (_, Some(Case::Capability)) => lang.pick(
            "Nada desde ReWALL: la app tiene que declarar que necesita la red.",
            "Nothing from ReWALL: the app has to declare that it needs the network.",
        ),
        _ => lang.pick(
            "Nada: ReWALL solo puede explicarlo.",
            "Nothing: ReWALL can only explain it.",
        ),
    }
}

pub(crate) fn see_details(lang: Lang, command: &str) -> String {
    tr!(
        lang,
        "Ver los detalles: {command}",
        "See the details: {command}"
    )
}

pub(crate) fn action(lang: Lang, action: &Action, program: &str) -> String {
    let text = match action {
        Action::DeleteProviderObjects {
            provider_name,
            filters: n_filters,
            sublayers: n_sublayers,
            ..
        } => {
            let (filters, sublayers) = (filters(lang, *n_filters), sublayers(lang, *n_sublayers));
            tr!(
                lang,
                "Borrar lo que dejó {provider_name}: {filters}, {sublayers} y su proveedor, con \
                 copia previa",
                "Delete what {provider_name} left behind: {filters}, {sublayers} and its provider, \
                 with a prior backup"
            )
        }
        Action::DeleteFilter { filter_name, .. } => tr!(
            lang,
            "Borrar solo el filtro «{filter_name}», con copia previa",
            "Delete only the filter “{filter_name}”, with a prior backup"
        ),
        Action::HardPermit { overrides, .. } => {
            let overrides = overrides.text(lang);
            tr!(
                lang,
                "Dar paso a {program} con un permiso duro de ReWALL, que anula el bloqueo de \
                 {overrides}",
                "Let {program} through with a hard permit from ReWALL, which overrides the block \
                 from {overrides}"
            )
        }
        Action::ChangeFirewallRule { rule_name } => tr!(
            lang,
            "Cambiar la regla «{rule_name}» del Firewall de Windows",
            "Change the Windows Firewall rule “{rule_name}”"
        ),
        Action::AskOwner { owner_name } => {
            let owner = owner_name.text(lang);
            tr!(
                lang,
                "Revisar la configuración de {owner}: borrar sus filtros podría romperlo, y los \
                 volvería a crear",
                "Check the settings of {owner}: deleting its filters could break it, and it would \
                 create them again"
            )
        }
        Action::EditRewallRule { filter_name, .. } => tr!(
            lang,
            "Cambiar o quitar la regla de ReWALL «{filter_name}»",
            "Change or remove the ReWALL rule “{filter_name}”"
        ),
        Action::Retry => lang
            .pick(
                "Volver a probar la conexión: si se bloquea otra vez, ReWALL lo explicará con el \
                 filtro nuevo",
                "Try the connection again: if it gets blocked again, ReWALL will explain it with \
                 the new filter",
            )
            .to_owned(),
    };
    match action.phase() {
        Some(phase) => tr!(
            lang,
            "{text} (llegará en la fase {phase}).",
            "{text} (coming in phase {phase})."
        ),
        None => format!("{text}."),
    }
}
