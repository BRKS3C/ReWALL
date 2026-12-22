//! Salida de un [`Diagnosis`]: texto en español para el usuario (como el ejemplo de `PLANS.md`,
//! "Salida") y JSON para los tests y el servicio.
//!
//! El texto tiene que poder leerlo alguien que no sabe qué es WFP: dice qué programa es, qué
//! lo bloquea y por qué gana, con los nombres exactos entre comillas, y qué se puede hacer.

use std::fmt::Write as _;
use std::net::IpAddr;

use rewall_model::{Direction, Signature, known_name};

use crate::diagnosis::{
    Action, Arbitration, BlockStrength, Case, Connection, Diagnosis, ExceptionReason, FilterRef,
    IdentityStatus, InstallState, LayerSimulation, OwnerCategory, OwnerStatus, ProductKind,
    RewallPosition, SubLayerDecision, Verdict,
};
use crate::owner::evidence_phrase;
use crate::query::Query;
use crate::text::{display_text, json_for_terminal};

mod details;
use details::details;

/// Ancho de la columna de etiquetas, sin la sangría.
const LABEL_WIDTH: usize = 12;
/// Entre la etiqueta y el valor: dos espacios, para que "Por qué gana" no se lea de corrido
/// con lo que sigue.
const GAP: &str = "  ";
/// Sangría de las filas.
const INDENT: &str = "  ";
/// Ancho total del texto.
const TEXT_WIDTH: usize = 76;

/// El diagnóstico como JSON legible (con sangría), sin salto de línea al final. Los caracteres
/// que podrían engañar a una consola van escapados ([`json_for_terminal`]): se lee igual.
pub fn render_json(diagnosis: &Diagnosis) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(diagnosis).map(|json| json_for_terminal(&json))
}

/// Opciones del texto de [`render_text_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextOptions {
    /// Añade la sección "Detalles": claves, identificadores, pesos, las pruebas del dueño una
    /// a una y, sin evento, lo que decide cada subcapa.
    pub details: bool,
    /// La orden que enseña los detalles (`rewall why java --details`): se ofrece como lo último
    /// de "Qué se puede hacer" si no van ya en el texto.
    pub details_command: Option<String>,
}

/// El diagnóstico como texto en español, terminado en salto de línea. Los textos de fuera
/// (nombres de filtros, rutas…) salen sin caracteres de control ni de dirección
/// ([`crate::display_text`]).
pub fn render_text(diagnosis: &Diagnosis) -> String {
    render_text_with(diagnosis, &TextOptions::default())
}

/// Como [`render_text`], con opciones: los detalles y la orden que los enseña.
pub fn render_text_with(diagnosis: &Diagnosis, options: &TextOptions) -> String {
    let mut out = String::new();
    let program = program_name(diagnosis);

    if diagnosis.verdict == Verdict::Unknown {
        out.push_str("No hay nada que explicar.\n");
        notes(&mut out, &diagnosis.notes);
        return out;
    }

    let inbound = diagnosis
        .connection
        .as_ref()
        .and_then(|c| c.direction)
        .or_else(|| diagnosis.query.as_ref().and_then(|q| q.direction))
        == Some(Direction::Inbound);
    let who = headline_name(diagnosis, &program);
    let headline = match (diagnosis.verdict, inbound) {
        (Verdict::Permitted, true) => format!("{who} puede recibir conexiones."),
        (Verdict::Permitted, false) => format!("{who} tiene internet."),
        (Verdict::Depends, true) => {
            format!("No se puede asegurar si {who} puede recibir conexiones.")
        }
        (Verdict::Depends, false) => format!("No se puede asegurar si {who} tiene internet."),
        (_, true) => format!("{who} no puede recibir conexiones."),
        (_, false) => format!("{who} no tiene internet."),
    };
    out.push_str(&display_text(&headline));
    out.push_str("\n\n");

    row(&mut out, "Programa", &program_lines(diagnosis, &program));

    if let Some(text) = diagnosis.connection.as_ref().and_then(connection_text) {
        row(&mut out, "Conexión", &[text]);
    } else if let Some(query) = &diagnosis.query {
        row(&mut out, "Conexión", &[query_text(query)]);
    }
    if !diagnosis.simulation.is_empty() {
        row(&mut out, "Resultado", &result_lines(&diagnosis.simulation));
    }
    match diagnosis.verdict {
        Verdict::Permitted => {
            row(&mut out, "Lo permite", &[allowed_by(diagnosis)]);
            if let Some(text) = why_it_passes(diagnosis) {
                row(&mut out, "Por qué gana", &[text]);
            }
        }
        Verdict::Depends => row(&mut out, "Lo decide", &[pending_text(diagnosis)]),
        Verdict::Blocked | Verdict::Unknown => {
            row(&mut out, "Lo bloquea", &[blocked_by(diagnosis)]);
            if let Some(text) = why_it_wins(diagnosis) {
                row(&mut out, "Por qué gana", &[text]);
            }
            if let Some(text) = others_text(diagnosis, &program, inbound) {
                row(&mut out, "Otros sí", &[text]);
            }
        }
    }
    let exceptions = exception_lines(&diagnosis.simulation);
    if !exceptions.is_empty() {
        row(&mut out, "Excepciones", &exceptions);
    }
    if let Some(text) = rewall_line(diagnosis) {
        row(&mut out, "ReWALL", &[text]);
    }

    out.push('\n');
    out.push_str(INDENT);
    out.push_str("Qué se puede hacer\n");
    if diagnosis.actions.is_empty() {
        let text = match (diagnosis.verdict, diagnosis.case) {
            (Verdict::Permitted, _) => "Nada: ya tiene paso.",
            (Verdict::Depends, _) => {
                "Probar la conexión: si se bloquea, ReWALL lo explicará con el evento del descarte."
            }
            (_, Some(Case::Capability)) => {
                "Nada desde ReWALL: la app tiene que declarar que necesita la red."
            }
            _ => "Nada: ReWALL solo puede explicarlo.",
        };
        list_item(&mut out, "-", text);
    }
    for (i, action) in diagnosis.actions.iter().enumerate() {
        list_item(
            &mut out,
            &format!("{}.", i + 1),
            &action_text(action, &program),
        );
    }
    if let Some(command) = options
        .details_command
        .as_deref()
        .filter(|_| !options.details)
    {
        let marker = if diagnosis.actions.is_empty() {
            "-".to_owned()
        } else {
            format!("{}.", diagnosis.actions.len() + 1)
        };
        list_item(
            &mut out,
            &marker,
            &format!("Ver los detalles: {}", display_text(command)),
        );
    }
    notes(&mut out, &diagnosis.notes);
    if options.details {
        details(&mut out, diagnosis);
    }
    out
}

/// Quién, en el titular: el nombre legible y, si es otro, el ejecutable entre paréntesis
/// (`Java(TM) Platform SE binary (java.exe)`).
fn headline_name(diagnosis: &Diagnosis, program: &str) -> String {
    match (&diagnosis.program.name, &diagnosis.program.exe_name) {
        (Some(name), Some(exe)) if !name.eq_ignore_ascii_case(exe) => format!("{name} ({exe})"),
        _ => program.to_owned(),
    }
}

/// La fila "Programa": nombre legible, editor y firma, como en el ejemplo de `PLANS.md`
/// (`Java(TM) Platform SE binary · Oracle America, Inc. (firmado)`), la ruta y lo que no se
/// sabe.
fn program_lines(diagnosis: &Diagnosis, program: &str) -> Vec<String> {
    let p = &diagnosis.program;
    let name = p.name.clone().unwrap_or_else(|| program.to_owned());
    let mut lines = Vec::new();
    let mut after_path = None;
    match &p.identity {
        None => lines.push(name),
        Some(IdentityStatus::Known(identity)) => {
            let company = identity
                .version
                .as_ref()
                .and_then(|v| v.company.as_deref())
                .map(str::trim)
                .filter(|c| !c.is_empty());
            let mut first = name;
            if let Some(company) = company {
                first.push_str(" · ");
                first.push_str(company);
            }
            let _ = write!(first, " ({})", signature_text(&identity.signature, company));
            lines.push(first);
        }
        Some(IdentityStatus::Missing) => {
            lines.push(name);
            after_path = Some("El archivo ya no existe en esa ruta.".to_owned());
        }
        Some(IdentityStatus::Unknown { reason }) => {
            lines.push(name);
            after_path = Some(format!(
                "No se sabe quién lo hizo ni quién lo firma: {}.",
                reason.trim_end_matches('.')
            ));
        }
    }
    if let Some(path) = p.path.as_ref().or(p.nt_path.as_ref()) {
        lines.push(path.clone());
    }
    lines.extend(after_path);
    if let Some(sid) = &p.package_sid {
        lines.push(format!("app de la Store ({sid})"));
    }
    lines
}

/// La firma, para el paréntesis de la fila "Programa". Si el firmante es el mismo editor, basta
/// con "firmado".
fn signature_text(signature: &Signature, company: Option<&str>) -> String {
    match signature {
        Signature::Valid { signer, .. } => match signer.as_deref().map(str::trim) {
            Some(signer)
                if !signer.is_empty()
                    && !company.is_some_and(|c| c.eq_ignore_ascii_case(signer)) =>
            {
                format!("firmado por {signer}")
            }
            _ => "firmado".to_owned(),
        },
        Signature::Invalid { signer, reason, .. } => match signer.as_deref().map(str::trim) {
            Some(signer) if !signer.is_empty() => {
                format!("firmado por {signer}, pero la firma NO es válida: {reason}")
            }
            _ => format!("la firma NO es válida: {reason}"),
        },
        Signature::Unsigned {
            catalog_checked: true,
        } => "sin firma".to_owned(),
        Signature::Unsigned {
            catalog_checked: false,
        } => "sin firma incrustada".to_owned(),
        Signature::Unknown { .. } => "no se pudo comprobar su firma".to_owned(),
    }
}

fn program_name(diagnosis: &Diagnosis) -> String {
    match (&diagnosis.program.exe_name, &diagnosis.program.package_sid) {
        (Some(exe), _) => exe.clone(),
        (None, Some(_)) => "Una app de la Store".to_owned(),
        (None, None) => "Un programa sin identificar".to_owned(),
    }
}

/// `saliente por TCP a 192.0.2.1:443, el 2026-12-18 16:56:54 UTC`.
fn connection_text(connection: &Connection) -> Option<String> {
    let protocol = connection.ip_protocol.map(protocol_name);
    let remote = connection
        .remote_addr
        .map(|addr| match (addr, connection.remote_port) {
            (IpAddr::V4(a), Some(port)) => format!("{a}:{port}"),
            (IpAddr::V6(a), Some(port)) => format!("[{a}]:{port}"),
            (a, None) => a.to_string(),
        });
    let (kind, preposition) = match connection.direction {
        Some(Direction::Inbound) => ("entrante", "desde"),
        Some(Direction::Outbound) => ("saliente", "a"),
        _ => ("de dirección desconocida", "con"),
    };
    let mut text = kind.to_owned();
    if let Some(protocol) = protocol {
        let _ = write!(text, " por {protocol}");
    }
    if let Some(remote) = remote {
        let _ = write!(text, " {preposition} {remote}");
    }
    let _ = write!(text, ", el {}", connection.time);
    Some(text)
}

fn protocol_name(protocol: u8) -> String {
    match protocol {
        1 => "ICMP".to_owned(),
        6 => "TCP".to_owned(),
        17 => "UDP".to_owned(),
        58 => "ICMPv6".to_owned(),
        other => format!("protocolo {other}"),
    }
}

/// `saliente por TCP a cualquier destino; sin evento: …`.
fn query_text(query: &Query) -> String {
    let (kind, preposition) = match query.direction {
        Some(Direction::Inbound) => ("entrante", "desde"),
        Some(Direction::Outbound) => ("saliente", "a"),
        _ => ("de dirección desconocida", "con"),
    };
    let mut text = kind.to_owned();
    if let Some(protocol) = query.ip_protocol {
        let _ = write!(text, " por {}", protocol_name(protocol));
    }
    let remote = match (query.remote_addr, query.remote_port) {
        (Some(IpAddr::V4(a)), Some(port)) => format!("{a}:{port}"),
        (Some(IpAddr::V6(a)), Some(port)) => format!("[{a}]:{port}"),
        (Some(a), None) => a.to_string(),
        (None, Some(port)) => format!("cualquier dirección, puerto {port}"),
        (None, None) => "cualquier dirección".to_owned(),
    };
    let _ = write!(
        text,
        " {preposition} {remote}. Sin evento: ReWALL lo deduce de las reglas de WFP."
    );
    text
}

/// `IPv4` o `IPv6`, según la capa.
fn ip_label(simulation: &LayerSimulation) -> &'static str {
    if simulation.layer_name.contains("_V6") {
        "IPv6"
    } else {
        "IPv4"
    }
}

/// Junta líneas iguales de varias capas: `IPv4 e IPv6: …`.
fn merge_by_layer(items: Vec<(&'static str, String)>) -> Vec<String> {
    let mut merged: Vec<(Vec<&'static str>, String)> = Vec::new();
    for (label, text) in items {
        match merged.iter_mut().find(|(_, t)| *t == text) {
            Some((labels, _)) => {
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
            None => merged.push((vec![label], text)),
        }
    }
    merged
        .into_iter()
        .map(|(labels, text)| {
            let labels: Vec<String> = labels.iter().map(|l| (*l).to_owned()).collect();
            let joined = match labels.as_slice() {
                [rest @ .., last] if !rest.is_empty() => format!("{} e {last}", rest.join(", ")),
                _ => labels.concat(),
            };
            format!("{joined}{text}")
        })
        .collect()
}

fn is_callout(filter: &FilterRef) -> bool {
    filter.action.contains("CALLOUT")
}

/// Una línea por capa (o por grupo de capas iguales) con su veredicto.
fn result_lines(simulation: &[LayerSimulation]) -> Vec<String> {
    let items = simulation
        .iter()
        .map(|s| {
            let text = match (s.verdict, &s.decided_by) {
                (Verdict::Blocked, Some(f)) => format!(": bloqueado por «{}».", f.name),
                (Verdict::Permitted, Some(f)) => format!(": permitido por «{}».", f.name),
                (Verdict::Permitted, None) => ": permitido (ningún filtro lo para).".to_owned(),
                (Verdict::Depends, Some(f)) if is_callout(f) => {
                    format!(": depende del driver de «{}».", f.name)
                }
                (Verdict::Depends, Some(f)) => format!(
                    ": depende: «{}» y otro filtro del mismo peso harían cosas distintas.",
                    f.name
                ),
                (verdict, _) => format!(": {}.", verdict_word(verdict)),
            };
            (ip_label(s), text)
        })
        .collect();
    merge_by_layer(items)
}

fn verdict_word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Permitted => "permitido",
        Verdict::Blocked => "bloqueado",
        Verdict::Depends => "depende",
        Verdict::Unknown => "no se sabe",
    }
}

/// La capa que se explica: la primera con el veredicto del diagnóstico.
fn primary(diagnosis: &Diagnosis) -> Option<&LayerSimulation> {
    diagnosis
        .simulation
        .iter()
        .find(|s| s.verdict == diagnosis.verdict)
}

/// Fila "Lo permite".
fn allowed_by(diagnosis: &Diagnosis) -> String {
    let Some(filter) = &diagnosis.filter else {
        return "ningún filtro: Windows deja pasar lo que ninguna regla bloquea.".to_owned();
    };
    let of = diagnosis
        .provider
        .as_ref()
        .map_or_else(String::new, |p| format!(", de {}", p.name));
    let place = diagnosis.sublayer.as_ref().map_or_else(String::new, |s| {
        format!(
            ", en la subcapa «{}» (peso {})",
            s.name,
            weight_text(s.weight)
        )
    });
    format!("el filtro «{}»{of}{place}.", filter.name)
}

/// Fila "Por qué gana" de un programa con paso: a qué bloqueo le gana el permiso y si es duro.
fn why_it_passes(diagnosis: &Diagnosis) -> Option<String> {
    let simulation = primary(diagnosis)?;
    let winner = simulation.decided_by.as_ref()?;
    let mut text = "Windows consulta los filtros de cada subcapa de más a menos peso y se queda \
                    con el primero que coincide."
        .to_owned();
    match simulation.overridden.as_slice() {
        [] => {
            let _ = write!(
                text,
                " «{}» es el primero que coincide en la suya.",
                winner.name
            );
        }
        [first, ..] => {
            let others = simulation.overridden_count - 1;
            let rest = if others == 0 {
                String::new()
            } else {
                format!(" y {}", plural(others, "otro filtro", "otros {} filtros"))
            };
            let _ = write!(
                text,
                " «{}» pesa más que «{}»{rest}, que lo habría{} bloqueado, así que decide antes.",
                winner.name,
                first.name,
                if others == 0 { "" } else { "n" }
            );
        }
    }
    let hard = simulation
        .sublayers
        .iter()
        .find(|s| s.filter.as_ref().map(|f| f.filter_id) == Some(winner.filter_id))
        .map(|s| s.decision);
    match hard {
        Some(SubLayerDecision::Permit { hard: true }) => text.push_str(
            " Es un permiso duro: ninguna subcapa con menos peso puede bloquearlo, salvo el veto \
             de un driver.",
        ),
        Some(SubLayerDecision::Permit { hard: false }) => text.push_str(
            " Es un permiso blando: una subcapa con menos peso podría bloquearlo, pero ninguna lo \
             hace.",
        ),
        _ => {}
    }
    Some(text)
}

/// Fila "Lo decide" de un veredicto que depende.
fn pending_text(diagnosis: &Diagnosis) -> String {
    let Some(simulation) = primary(diagnosis) else {
        return "algo que ReWALL no puede saber sin probar la conexión.".to_owned();
    };
    match &simulation.decided_by {
        Some(f) if is_callout(f) => format!(
            "el driver del filtro «{}» (un callout, en la subcapa «{}»): ReWALL no puede saber sin \
             probar si lo deja pasar.",
            f.name, f.sublayer
        ),
        Some(f) => format!(
            "el filtro «{}» y otro del mismo peso de la subcapa «{}» harían cosas distintas, y \
             Windows no documenta cuál consulta antes.",
            f.name, f.sublayer
        ),
        None => "algo que ReWALL no puede saber sin probar la conexión.".to_owned(),
    }
}

/// Fila "Otros sí" (paso 9).
fn others_text(diagnosis: &Diagnosis, program: &str, inbound: bool) -> Option<String> {
    let others = diagnosis.others.as_ref()?;
    let mut text = String::new();
    if others.programs > 0 {
        let mut examples: Vec<String> = others
            .examples
            .iter()
            .take(TEXT_EXAMPLES)
            .cloned()
            .collect();
        if others.programs > examples.len()
            && let Some(last) = examples.last_mut()
        {
            last.push('…');
        }
        let who = plural(others.programs, "otro programa", "otros {} programas");
        let can = if inbound {
            "pueden recibir conexiones"
        } else {
            "tienen internet"
        };
        let _ = write!(
            text,
            "En la misma subcapa hay permisos con más peso que este bloqueo para {who} ({}): \
             por eso esos sí {can}.",
            examples.join(", ")
        );
    }
    let own = match others.own {
        0 => format!("Ninguno es para {program}."),
        n => format!(
            "{} para {program}, pero no sirve{} para esta conexión.",
            plural(n, "Hay uno", "Hay {}"),
            if n == 1 { "" } else { "n" }
        ),
    };
    if text.is_empty() {
        text = own;
    } else {
        text.push(' ');
        text.push_str(&own);
    }
    Some(text)
}

/// Cuántos nombres se citan en el texto (excepciones y "Otros sí").
const TEXT_EXAMPLES: usize = 3;

/// "según el destino", "según el usuario o el servicio que lo ejecute"…
fn reason_text(reason: &ExceptionReason) -> String {
    match reason {
        ExceptionReason::SameWeight => {
            "si Windows consulta antes un filtro del mismo peso".to_owned()
        }
        ExceptionReason::Driver => "si interviene un driver".to_owned(),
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
                    f if f.starts_with("IP_REMOTE_") => add("el destino".to_owned()),
                    f if f.starts_with("IP_LOCAL_ADDRESS") || f == "IP_LOCAL_PORT" => {
                        add("la dirección o el puerto local".to_owned());
                    }
                    "ALE_USER_ID" => add("el usuario o el servicio que lo ejecute".to_owned()),
                    "ALE_APP_ID" => {
                        add("cómo escriba Windows las letras no ASCII de su ruta".to_owned());
                    }
                    f => others.push(f),
                }
            }
            if !others.is_empty() {
                add(format!(
                    "otros datos que ReWALL aún no evalúa ({})",
                    others.join(", ")
                ));
            }
            format!("según {}", join_spanish(&parts))
        }
    }
}

/// Una línea por grupo de excepciones (juntando las capas iguales).
fn exception_lines(simulation: &[LayerSimulation]) -> Vec<String> {
    let items = simulation
        .iter()
        .flat_map(|s| s.exceptions.iter().map(move |e| (ip_label(s), e)))
        .map(|(label, e)| {
            let many = e.count != 1;
            let effect = match e.verdict {
                Verdict::Permitted => {
                    if many {
                        "le darían paso"
                    } else {
                        "le daría paso"
                    }
                }
                Verdict::Blocked => {
                    if many {
                        "lo bloquearían"
                    } else {
                        "lo bloquearía"
                    }
                }
                _ if e.examples.iter().any(is_callout) => {
                    if many {
                        "dejarían el resultado en manos de un driver"
                    } else {
                        "dejaría el resultado en manos de un driver"
                    }
                }
                _ => {
                    if many {
                        "lo dejarían sin decidir"
                    } else {
                        "lo dejaría sin decidir"
                    }
                }
            };
            let mut names: Vec<String> = Vec::new();
            for f in &e.examples {
                let name = format!("«{}»", f.name);
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            names.truncate(TEXT_EXAMPLES - 1);
            let more = if e.count > names.len() { "…" } else { "" };
            let text = format!(
                ", {}: {} {effect} ({}{more}).",
                reason_text(&e.reason),
                plural(e.count, "1 filtro", "{} filtros"),
                names.join(", ")
            );
            (label, text)
        })
        .collect();
    merge_by_layer(items)
}

fn state_phrase(owner: &OwnerStatus) -> &'static str {
    match owner.state {
        InstallState::Installed => "que sigue instalado",
        InstallState::NotInstalled => "que NO está instalado",
        InstallState::ProbablyNotInstalled => "que probablemente ya no está instalado",
        InstallState::Unknown => "del que no se sabe si sigue instalado",
    }
}

/// "del cortafuegos", "del programa de VPN"… (siempre en masculino, para que concuerde con
/// "que sigue instalado").
fn kind_noun(kind: Option<ProductKind>) -> &'static str {
    match kind {
        Some(ProductKind::Firewall) => "del cortafuegos",
        Some(ProductKind::Vpn) => "del programa de VPN",
        Some(ProductKind::Antivirus) => "del antivirus",
        Some(ProductKind::Unknown) | None => "del programa",
    }
}

/// "a", "a y b", "a, b y c".
fn join_spanish(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} y {last}", rest.join(", ")),
    }
}

/// Pruebas del dueño en una frase, sin repetir: "no tiene servicio y su carpeta ya no existe".
fn evidence_text(owner: &OwnerStatus) -> String {
    let mut phrases: Vec<String> = Vec::new();
    for phrase in owner.evidence.iter().filter_map(evidence_phrase) {
        if !phrases.contains(&phrase) {
            phrases.push(phrase);
        }
    }
    join_spanish(&phrases)
}

fn blocked_by(diagnosis: &Diagnosis) -> String {
    let filter = diagnosis.filter.as_ref();
    let filter_name = filter.map_or_else(String::new, |f| f.name.clone());
    match (diagnosis.case, filter, diagnosis.owner.as_ref()) {
        (Some(Case::Capability), _, _) => {
            "Windows, porque la app no declara que necesite la red.".to_owned()
        }
        (Some(Case::FilterGone), _, _) | (_, None, _) => {
            let id = diagnosis
                .filter_id
                .map(|id| format!(" (identificador {id})"))
                .unwrap_or_default();
            format!("un filtro que ya no existe{id}.")
        }
        (Some(Case::WindowsFirewall), _, _) => {
            format!("la regla «{filter_name}» del Firewall de Windows.")
        }
        (Some(Case::Rewall), _, _) => format!("una regla de ReWALL: «{filter_name}»."),
        (Some(Case::Callout), Some(f), owner) => {
            let callout = f
                .callout_key
                .as_ref()
                .map(|k| match k.guid().and_then(known_name) {
                    Some(name) => format!(" «{name}»"),
                    None => format!(" {k}"),
                })
                .unwrap_or_default();
            let of = owner.map_or_else(String::new, |o| format!(", de {}", o.name));
            format!(
                "el filtro «{filter_name}»{of}, que pasa la decisión a un driver (callout{callout})."
            )
        }
        (_, Some(_), Some(owner)) if owner.category == OwnerCategory::Windows => format!(
            "el filtro «{filter_name}», de un componente de Windows ({}).",
            owner.name
        ),
        (_, Some(_), Some(owner)) if owner.category == OwnerCategory::RewallTests => format!(
            "el filtro «{filter_name}», de los tests de ReWALL: es de una prueba en curso, y \
             Windows lo borra cuando acaba."
        ),
        (case, Some(_), Some(owner)) => {
            let evidence = evidence_text(owner);
            let evidence = if evidence.is_empty() {
                String::new()
            } else {
                format!(" ({evidence})")
            };
            let mut text = format!(
                "el filtro «{filter_name}», {} {}, {}{evidence}",
                kind_noun(owner.kind),
                owner.name,
                state_phrase(owner)
            );
            if case == Some(Case::Orphan) {
                text.push_str(match owner.state {
                    InstallState::NotInstalled => ": es un resto que dejó al desinstalarse.",
                    _ => ": parece un resto que dejó al desinstalarse.",
                });
            } else {
                text.push('.');
            }
            text
        }
        (_, Some(_), None) => format!("el filtro «{filter_name}»."),
    }
}

/// `0xFFFE`.
fn weight_text(weight: u16) -> String {
    format!("{weight:#06X}")
}

fn why_it_wins(diagnosis: &Diagnosis) -> Option<String> {
    let sublayer = diagnosis.sublayer.as_ref()?;
    let arbitration = diagnosis.arbitration.as_ref();
    let place = format!(
        "la subcapa «{}», de peso {}",
        sublayer.name,
        weight_text(sublayer.weight)
    );
    match diagnosis.strength? {
        BlockStrength::Hard => {
            let mut text = format!(
                "Windows consulta los grupos de filtros (subcapas) de más a menos peso, y un \
                 bloqueo duro como este no lo puede anular ningún grupo con menos peso. Este \
                 filtro está en {place}"
            );
            if let Some(top) = arbitration.and_then(|a| a.top_windows.as_ref())
                && sublayer.weight > top.weight
            {
                let _ = write!(
                    text,
                    ", por encima de todas las de Windows (la más alta pesa {})",
                    weight_text(top.weight)
                );
            }
            text.push_str(
                ": ningún filtro con menos peso, sea de otro cortafuegos o de Windows, puede \
                 darle paso.",
            );
            if let Some(heavier) = arbitration.map(|a| a.heavier.len()).filter(|&n| n > 0) {
                text.push(' ');
                text.push_str(&plural(
                    heavier,
                    "La subcapa con más peso que actúa aquí no le dio un permiso duro.",
                    "Las {} subcapas con más peso que actúan aquí no le dieron un permiso duro.",
                ));
            }
            Some(text)
        }
        BlockStrength::Callout => Some(format!(
            "el filtro está en {place} y deja la decisión a un driver, que puede bloquear incluso \
             lo que otra regla permita con un permiso duro."
        )),
        BlockStrength::NotABlock => Some(format!(
            "el filtro está en {place}, pero no es un bloqueo: ReWALL no sabe por qué se \
             descartó."
        )),
        BlockStrength::Capability => None,
    }
}

/// "1 filtro" / "472 filtros"; `many` lleva `{}` para el número.
fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        one.to_owned()
    } else {
        many.replace("{}", &n.to_string())
    }
}

fn rewall_line(diagnosis: &Diagnosis) -> Option<String> {
    let arbitration: &Arbitration = diagnosis.arbitration.as_ref()?;
    let rewall = weight_text(arbitration.rewall_weight);
    match diagnosis.case? {
        Case::Rewall | Case::Callout | Case::Capability | Case::FilterGone => None,
        _ => Some(match arbitration.rewall {
            RewallPosition::Above => format!(
                "pondrá sus permisos en una subcapa de peso {rewall}, más que esta, así que un \
                 permiso duro de ReWALL sí podría ganarle."
            ),
            RewallPosition::Tie => format!(
                "su subcapa pesa también {rewall}. Con un empate, Windows no garantiza cuál de \
                 las dos decide antes, así que ninguna regla de ReWALL puede asegurar que le gane."
            ),
            RewallPosition::Below => format!(
                "su subcapa pesa {rewall}, menos que esta: ninguna regla de ReWALL puede ganarle."
            ),
        }),
    }
}

fn action_text(action: &Action, program: &str) -> String {
    let text = match action {
        Action::DeleteProviderObjects {
            provider_name,
            filters,
            sublayers,
            ..
        } => format!(
            "Borrar lo que dejó {provider_name}: {}, {} y su proveedor, con copia previa",
            plural(*filters, "1 filtro", "{} filtros"),
            plural(*sublayers, "1 subcapa", "{} subcapas"),
        ),
        Action::DeleteFilter { filter_name, .. } => {
            format!("Borrar solo el filtro «{filter_name}», con copia previa")
        }
        Action::HardPermit { overrides, .. } => format!(
            "Dar paso a {program} con un permiso duro de ReWALL, que anula el bloqueo de \
             {overrides}"
        ),
        Action::ChangeFirewallRule { rule_name } => {
            format!("Cambiar la regla «{rule_name}» del Firewall de Windows")
        }
        Action::AskOwner { owner_name } => format!(
            "Revisar la configuración de {owner_name}: borrar sus filtros podría romperlo, y los \
             volvería a crear"
        ),
        Action::EditRewallRule { filter_name, .. } => {
            format!("Cambiar o quitar la regla de ReWALL «{filter_name}»")
        }
        Action::Retry => {
            "Volver a probar la conexión: si se bloquea otra vez, ReWALL lo explicará con el \
             filtro nuevo"
                .to_owned()
        }
    };
    match action.phase() {
        Some(phase) => format!("{text} (llegará en la fase {phase})."),
        None => format!("{text}."),
    }
}

/// Una fila con etiqueta: cada elemento de `values` empieza en una línea nueva y se parte al
/// ancho del texto.
fn row(out: &mut String, label: &str, values: &[String]) {
    let pad = INDENT.len() + LABEL_WIDTH + GAP.len();
    let width = TEXT_WIDTH.saturating_sub(pad);
    let mut first = true;
    for value in values {
        for line in wrap(value, width) {
            if first {
                let _ = writeln!(out, "{INDENT}{label:<LABEL_WIDTH$}{GAP}{line}");
                first = false;
            } else {
                let _ = writeln!(out, "{:pad$}{line}", "");
            }
        }
    }
}

/// Un elemento de lista con sangría francesa.
fn list_item(out: &mut String, marker: &str, text: &str) {
    let lead = format!("{INDENT}{INDENT}{marker} ");
    let pad = lead.chars().count();
    for (i, line) in wrap(text, TEXT_WIDTH.saturating_sub(pad))
        .into_iter()
        .enumerate()
    {
        if i == 0 {
            let _ = writeln!(out, "{lead}{line}");
        } else {
            let _ = writeln!(out, "{:pad$}{line}", "");
        }
    }
}

fn notes(out: &mut String, notes: &[String]) {
    if notes.is_empty() {
        return;
    }
    out.push('\n');
    out.push_str(INDENT);
    out.push_str("Notas\n");
    for note in notes {
        list_item(out, "-", note);
    }
}

/// Parte un texto en líneas de como mucho `width` caracteres, por los espacios. Una palabra
/// más larga (una ruta) va sola en su línea. Antes lo limpia ([`display_text`]): todo lo que
/// se escribe en filas y listas pasa por aquí.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let text = display_text(text);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut len = 0;
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if len > 0 && len + 1 + word_len > width {
            lines.push(std::mem::take(&mut line));
            len = 0;
        }
        if len > 0 {
            line.push(' ');
            len += 1;
        }
        line.push_str(word);
        len += word_len;
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}
