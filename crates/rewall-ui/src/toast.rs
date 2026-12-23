//! Qué dice cada aviso (R14) y qué significa lo que se pulsa en él. Todo texto, sin tocar Windows.
//!
//! Los nombres los escribe quien creó el filtro o compiló el programa (P2 y P3 de `THREAT-MODEL.md`):
//! aquí se limpian y se cortan, y `rewall_sys::ui` los pone en el XML como texto. Cada línea empieza con
//! palabras de ReWALL, así que un nombre no puede pasar por una orden de Windows (`ms-resource:`…).
//! Ninguna ruta de fuera acaba en imagen ni en enlace: lo que se pulsa solo lleva un número de bloqueo.

use std::sync::mpsc::{Receiver, sync_channel};

use rewall_diag::{
    Case, Diagnosis, IdentityStatus, InstallState, Note, OwnerCategory, OwnerStatus, Program,
    app_id_key, display_text,
};
use rewall_ipc::{BlockEntry, BlockId, Notice};
use rewall_model::{Lang, Signature, tr};
use rewall_sys::ui::Toast;

use crate::args::block_id;

/// Lo más largo de cada dato de fuera: lo importante de la línea tiene que caber entero.
const MAX_PROGRAM: usize = 60;
const MAX_EXE: usize = 40;
const MAX_OWNER: usize = 50;
const MAX_FILTER: usize = 60;
const MAX_PUBLISHER: usize = 50;
const MAX_SUMMARY_NAME: usize = 30;
/// Los programas que se nombran en un resumen.
const SUMMARY_NAMES: usize = 3;
/// El resumen es uno solo: el siguiente lo sustituye.
const SUMMARY_TAG: &str = "summary";

/// Qué hacer con un aviso del servicio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Show(Toast),
    /// Más veces lo mismo: se pone al día el pie del aviso, si sigue ahí, sin volver a enseñarlo.
    Update {
        tag: String,
        foot: String,
    },
}

/// Lo que se ha pulsado en un aviso.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activation {
    /// "Silenciar este programa".
    Mute(BlockId),
    /// El aviso mismo o "Ver por qué": abre la ventana con ese bloqueo.
    Open(BlockId),
    /// Un resumen: abre la ventana, sin elegir ninguno.
    Show,
}

/// Lee lo que Windows devuelve al pulsar, que cualquier programa del usuario puede inventarse (N2): solo
/// vale exactamente lo que ReWALL escribe.
pub fn activation(arguments: &str) -> Option<Activation> {
    if arguments == SHOW {
        return Some(Activation::Show);
    }
    let (verb, number) = arguments.split_once('=')?;
    let id = block_id(number.as_ref())?;
    match verb {
        "mute" => Some(Activation::Mute(id)),
        "open" => Some(Activation::Open(id)),
        _ => None,
    }
}

/// Lo que lleva un aviso que abre la ventana sin un bloqueo en concreto.
const SHOW: &str = "show";

/// Los clics que esperan a que se atiendan: una persona no pulsa tantos a la vez.
const MAX_CLICKS: usize = 16;

/// Por dónde llegan los clics: lo que dice el activador entra por la función, sin esperar, y sale leído.
/// Con la cola llena, o si no es de ReWALL, se descarta.
pub fn click_queue() -> (impl Fn(&str) + Send + Sync, Receiver<Activation>) {
    let (send, clicks) = sync_channel(MAX_CLICKS);
    let click = move |arguments: &str| {
        if let Some(activation) = activation(arguments) {
            let _ = send.try_send(activation);
        }
    };
    (click, clicks)
}

/// El aviso de un bloqueo, de varios o de más veces lo mismo.
pub fn from_notice(notice: &Notice, lang: Lang) -> Option<Message> {
    match notice {
        Notice::Block(entry) => Some(Message::Show(block(entry, lang))),
        Notice::Update(entry) => Some(Message::Update {
            tag: tag(entry),
            foot: foot(entry, lang),
        }),
        Notice::Many { blocks, more } => {
            let programs = blocks.iter().map(|block| &block.program);
            Some(Message::Show(summary(programs, *more, lang)))
        }
    }
}

/// El aviso de que "Silenciar" no ha funcionado.
pub fn mute_failed(lang: Lang) -> Toast {
    Toast {
        tag: "mute-failed".to_owned(),
        lines: vec![
            lang.pick(
                "No se pudo silenciar el programa",
                "The program was not muted",
            )
            .to_owned(),
            lang.pick(
                "Comprueba que el servicio de ReWALL funciona.",
                "Check that the ReWALL service is running.",
            )
            .to_owned(),
        ],
        foot: String::new(),
        actions: Vec::new(),
        launch: SHOW.to_owned(),
    }
}

fn block(entry: &BlockEntry, lang: Lang) -> Toast {
    let diagnosis = &entry.diagnosis;
    let program = program_name(&diagnosis.program, lang);
    let mut lines = vec![tr!(
        lang,
        "Sin internet: {program}",
        "No internet: {program}"
    )];
    lines.extend(cause(diagnosis, lang));
    let id = entry.id.0;
    let why = lang.pick("Ver por qué", "See why");
    let mut actions = vec![(why.to_owned(), format!("open={id}"))];
    // Sin ruta no hay a quién silenciar.
    if diagnosis.program.nt_path.is_some() {
        let label = lang.pick("Silenciar este programa", "Mute this program");
        actions.push((label.to_owned(), format!("mute={id}")));
    }
    Toast {
        tag: tag(entry),
        lines,
        foot: foot(entry, lang),
        actions,
        launch: format!("open={id}"),
    }
}

/// Un texto de fuera, en una línea de como mucho `max` caracteres. Vacío si no queda nada que ver.
fn clean(text: &str, max: usize) -> String {
    // U+FFFE y U+FFFF no caben en un XML.
    let visible: String = display_text(text)
        .chars()
        .filter(|&c| u32::from(c) & 0xFFFF < 0xFFFE)
        .collect();
    let words = visible.split_whitespace().collect::<Vec<_>>().join(" ");
    if words.chars().count() <= max {
        return words;
    }
    let mut short: String = words.chars().take(max.saturating_sub(1)).collect();
    short.push('…');
    short
}

fn some_clean(text: Option<&str>, max: usize) -> Option<String> {
    text.map(|text| clean(text, max))
        .filter(|text| !text.is_empty())
}

/// El nombre legible y, si es otro, el ejecutable entre paréntesis. El nombre lo pone quien compiló el
/// programa: el ejecutable al lado ayuda a no creérselo.
fn program_name(program: &Program, lang: Lang) -> String {
    let name = some_clean(program.name.as_deref(), MAX_PROGRAM);
    let exe = some_clean(program.exe_name.as_deref(), MAX_EXE);
    match (name, exe) {
        (Some(name), Some(exe)) if !name.eq_ignore_ascii_case(&exe) => format!("{name} ({exe})"),
        (_, Some(exe)) => exe,
        (Some(name), None) => name,
        (None, None) if program.package_sid.is_some() => {
            lang.pick("Una app de la Store", "A Store app").to_owned()
        }
        (None, None) => lang
            .pick("Un programa sin identificar", "An unidentified program")
            .to_owned(),
    }
}

/// Quién lo bloquea, en una o dos líneas.
fn cause(diagnosis: &Diagnosis, lang: Lang) -> Vec<String> {
    let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
    let filter = diagnosis
        .filter
        .as_ref()
        .map(|filter| clean(&filter.name, MAX_FILTER))
        .filter(|name| !name.is_empty());
    let owner = diagnosis.owner.as_ref();
    let owner_name = owner.and_then(|o| some_clean(Some(o.name.text(lang)), MAX_OWNER));
    let rule = |name: &String| tr!(lang, "Regla «{name}».", "Rule “{name}”.");
    let named = |name: &String| tr!(lang, "Filtro «{name}».", "Filter “{name}”.");

    let (first, mut second) = match diagnosis.case {
        Some(Case::Capability) => (
            fixed(
                "Lo bloquea Windows: la app no declara que use la red.",
                "Windows blocks it: the app does not declare that it uses the network.",
            ),
            None,
        ),
        Some(Case::FilterGone) => (
            fixed(
                "Lo bloqueó un filtro que ya no existe.",
                "It was blocked by a filter that no longer exists.",
            ),
            None,
        ),
        Some(Case::WindowsFirewall) => (
            fixed(
                "Lo bloquea el Firewall de Windows.",
                "Blocked by Windows Firewall.",
            ),
            filter.as_ref().map(rule),
        ),
        Some(Case::Rewall) => (
            fixed(
                "Lo bloquea una regla de ReWALL.",
                "Blocked by a ReWALL rule.",
            ),
            filter.as_ref().map(rule),
        ),
        Some(Case::Callout) => (
            match &owner_name {
                Some(owner) => tr!(
                    lang,
                    "Lo decide un driver de {owner}.",
                    "A driver from {owner} decides."
                ),
                None => fixed("Lo decide un driver.", "A driver decides."),
            },
            filter.as_ref().map(named),
        ),
        _ => match (owner, &owner_name, &filter) {
            (Some(owner), Some(name), _) => {
                (by_owner(owner, name, lang), filter.as_ref().map(named))
            }
            (_, _, Some(filter)) => (
                tr!(
                    lang,
                    "Lo bloquea el filtro «{filter}».",
                    "Blocked by the filter “{filter}”."
                ),
                None,
            ),
            _ => (
                fixed(
                    "No se sabe qué lo bloquea.",
                    "It is not known what blocks it.",
                ),
                None,
            ),
        },
    };
    if diagnosis
        .notes
        .iter()
        .any(|note| matches!(note, Note::PermitLetterCase { .. }))
    {
        let warning = fixed(
            "Hay un permiso que Windows no aplica por las mayúsculas.",
            "A permit rule is ignored by Windows because of letter case.",
        );
        second = Some(match second {
            Some(second) => format!("{second} {warning}"),
            None => warning,
        });
    }
    std::iter::once(first).chain(second).collect()
}

/// De un dueño, y si ya no está instalado, con su grado de certeza.
fn by_owner(owner: &OwnerStatus, name: &str, lang: Lang) -> String {
    match owner.category {
        OwnerCategory::Windows => tr!(
            lang,
            "Lo bloquea Windows ({name}).",
            "Blocked by Windows ({name})."
        ),
        OwnerCategory::RewallTests => lang
            .pick(
                "Lo bloquea un filtro de los tests de ReWALL.",
                "Blocked by a filter from the ReWALL tests.",
            )
            .to_owned(),
        _ => {
            let gone = match owner.state {
                InstallState::NotInstalled => lang.pick(
                    ", que ya no está instalado",
                    ", which is no longer installed",
                ),
                InstallState::ProbablyNotInstalled => lang.pick(
                    ", que probablemente ya no está instalado",
                    ", which is probably no longer installed",
                ),
                InstallState::Installed | InstallState::Unknown => "",
            };
            tr!(lang, "Lo bloquea {name}{gone}.", "Blocked by {name}{gone}.")
        }
    }
}

/// El editor, solo con una firma válida, y las veces si son más de una.
fn foot(entry: &BlockEntry, lang: Lang) -> String {
    let publisher = match &entry.diagnosis.program.identity {
        Some(IdentityStatus::Known(identity)) => match &identity.signature {
            Signature::Valid { signer, .. } => some_clean(signer.as_deref(), MAX_PUBLISHER),
            _ => None,
        },
        _ => None,
    };
    let mut parts: Vec<String> = publisher
        .map(|name| tr!(lang, "Editor: {name}", "Publisher: {name}"))
        .into_iter()
        .collect();
    let count = entry.count;
    if count > 1 {
        parts.push(tr!(lang, "{count} veces", "{count} times"));
    }
    parts.join(" · ")
}

/// El del programa: el mismo programa sustituye su aviso en vez de apilar otro.
fn tag(entry: &BlockEntry) -> String {
    let program = &entry.diagnosis.program;
    let key = match (&program.nt_path, &program.package_sid, &program.exe_name) {
        (Some(path), _, _) => app_id_key(path),
        (None, Some(sid), _) => sid.clone(),
        (None, None, Some(exe)) => exe.clone(),
        (None, None, None) => entry.id.0.to_string(),
    };
    // FNV-1a: la etiqueta admite 64 caracteres y una ruta no cabe.
    let hash = key.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    });
    format!("p{hash:016x}")
}

fn summary<'a>(programs: impl Iterator<Item = &'a Program>, more: u64, lang: Lang) -> Toast {
    let mut names: Vec<String> = Vec::new();
    for program in programs {
        let name = some_clean(program.exe_name.as_deref(), MAX_SUMMARY_NAME)
            .or_else(|| some_clean(program.name.as_deref(), MAX_SUMMARY_NAME));
        if let Some(name) = name
            && !names.iter().any(|n| n.eq_ignore_ascii_case(&name))
        {
            names.push(name);
        }
    }
    let unnamed = names.len().saturating_sub(SUMMARY_NAMES);
    names.truncate(SUMMARY_NAMES);
    let rest = more.saturating_add(u64::try_from(unnamed).unwrap_or(u64::MAX));
    // La línea empieza con una palabra de ReWALL, no con el primer nombre (I86).
    let list = if names.is_empty() {
        match rest {
            1 => lang.pick("1 bloqueo nuevo.", "1 new block.").to_owned(),
            _ => tr!(lang, "{rest} bloqueos nuevos.", "{rest} new blocks."),
        }
    } else if rest == 0 {
        let names = lang.join(&names);
        tr!(lang, "Programas: {names}.", "Programs: {names}.")
    } else {
        let names = names.join(", ");
        tr!(
            lang,
            "Programas: {names} y {rest} más.",
            "Programs: {names} and {rest} more."
        )
    };
    let title = lang.pick(
        "Varios programas sin internet",
        "Several programs have no internet",
    );
    Toast {
        tag: SUMMARY_TAG.to_owned(),
        lines: vec![title.to_owned(), list],
        foot: String::new(),
        actions: Vec::new(),
        launch: SHOW.to_owned(),
    }
}

#[cfg(test)]
mod tests;
