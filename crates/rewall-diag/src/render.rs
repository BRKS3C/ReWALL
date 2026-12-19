//! Salida de un [`Diagnosis`]: texto en español para el usuario (como el ejemplo de `PLANS.md`,
//! "Salida") y JSON para los tests y el servicio.
//!
//! El texto tiene que poder leerlo alguien que no sabe qué es WFP: dice qué programa es, qué
//! lo bloquea y por qué gana, con los nombres exactos entre comillas, y qué se puede hacer.

use std::fmt::Write as _;
use std::net::IpAddr;

use rewall_model::{Direction, known_name};

use crate::diagnosis::{
    Action, Arbitration, BlockStrength, Case, Connection, Diagnosis, InstallState, OwnerCategory,
    OwnerStatus, RewallPosition, Verdict,
};
use crate::owner::evidence_phrase;

/// Ancho de la columna de etiquetas, sin la sangría.
const LABEL_WIDTH: usize = 12;
/// Entre la etiqueta y el valor: dos espacios, para que "Por qué gana" no se lea de corrido
/// con lo que sigue.
const GAP: &str = "  ";
/// Sangría de las filas.
const INDENT: &str = "  ";
/// Ancho total del texto.
const TEXT_WIDTH: usize = 76;

/// El diagnóstico como JSON legible (con sangría), sin salto de línea al final.
pub fn render_json(diagnosis: &Diagnosis) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(diagnosis)
}

/// El diagnóstico como texto en español, terminado en salto de línea.
pub fn render_text(diagnosis: &Diagnosis) -> String {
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
        .is_some_and(|c| c.direction == Some(Direction::Inbound));
    let headline = if inbound {
        format!("{program} no puede recibir conexiones.")
    } else {
        format!("{program} no tiene internet.")
    };
    out.push_str(&headline);
    out.push_str("\n\n");

    // Programa.
    let mut lines = vec![program.clone()];
    if let Some(path) = diagnosis
        .program
        .path
        .as_ref()
        .or(diagnosis.program.nt_path.as_ref())
    {
        lines.push(path.clone());
    }
    if let Some(sid) = &diagnosis.program.package_sid {
        lines.push(format!("app de la Store ({sid})"));
    }
    row(&mut out, "Programa", &lines);

    if let Some(text) = diagnosis.connection.as_ref().and_then(connection_text) {
        row(&mut out, "Conexión", &[text]);
    }
    row(&mut out, "Lo bloquea", &[blocked_by(diagnosis)]);
    if let Some(text) = why_it_wins(diagnosis) {
        row(&mut out, "Por qué gana", &[text]);
    }
    if let Some(text) = rewall_line(diagnosis) {
        row(&mut out, "ReWALL", &[text]);
    }

    out.push('\n');
    out.push_str(INDENT);
    out.push_str("Qué se puede hacer\n");
    if diagnosis.actions.is_empty() {
        let text = match diagnosis.case {
            Some(Case::Capability) => {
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
    notes(&mut out, &diagnosis.notes);
    out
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
    let protocol = connection.ip_protocol.map(|p| match p {
        1 => "ICMP".to_owned(),
        6 => "TCP".to_owned(),
        17 => "UDP".to_owned(),
        58 => "ICMPv6".to_owned(),
        other => format!("protocolo {other}"),
    });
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

fn state_phrase(owner: &OwnerStatus) -> &'static str {
    match owner.state {
        InstallState::Installed => "que sigue instalado",
        InstallState::NotInstalled => "que NO está instalado",
        InstallState::ProbablyNotInstalled => "que probablemente ya no está instalado",
        InstallState::Unknown => "del que no se sabe si sigue instalado",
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
        (case, Some(_), Some(owner)) => {
            let evidence = evidence_text(owner);
            let evidence = if evidence.is_empty() {
                String::new()
            } else {
                format!(" ({evidence})")
            };
            let mut text = format!(
                "el filtro «{filter_name}», del programa {}, {}{evidence}",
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
/// más larga (una ruta) va sola en su línea.
fn wrap(text: &str, width: usize) -> Vec<String> {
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
