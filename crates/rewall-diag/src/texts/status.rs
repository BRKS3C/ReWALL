//! El informe de `rewall status`: `status.rs` lo calcula y coloca, y las frases están aquí.

use rewall_model::{Lang, WfpReason, tr};

use super::owner::evidence_text;
use super::{filters, weight};
use crate::cache::{MAX_CACHED_BYTES, MAX_ENTRIES};
use crate::diagnosis::{InstallState, OwnerCategory, OwnerStatus, ProductKind};
use crate::status::{
    EventCollection, HistoryProblem, HistoryStatus, MAX_CHECKED_OWNERS, ProviderStatus,
    StateSource, SubLayerStatus, WeightTie,
};

pub(crate) fn title(lang: Lang, source: &StateSource) -> String {
    match source {
        StateSource::Live => lang
            .pick("Estado de WFP en este PC.", "WFP state on this PC.")
            .to_owned(),
        StateSource::Service => lang
            .pick(
                "Estado de WFP en este PC, según el servicio de ReWALL.",
                "WFP state on this PC, as reported by the ReWALL service.",
            )
            .to_owned(),
        StateSource::Copy { file } => tr!(
            lang,
            "Estado de WFP de la copia «{file}».",
            "WFP state in the copy “{file}”."
        ),
    }
}

// --- Huérfanos ----------------------------------------------------------------------------------

pub(crate) fn no_orphans(lang: Lang) -> &'static str {
    lang.pick(
        "Sin huérfanos: ningún proveedor es de un programa que ya no esté instalado.",
        "No orphans: no provider belongs to a program that is no longer installed.",
    )
}

pub(crate) fn orphans_warning(lang: Lang, orphans: usize) -> String {
    match orphans {
        1 => lang
            .pick(
                "¡Atención! Hay 1 proveedor huérfano: sus reglas siguen activas aunque su programa \
                 ya no está, y pueden dejar sin red a cualquier programa. Para saber si bloquean a \
                 uno: rewall why <programa>.",
                "Warning! There is 1 orphaned provider: its rules are still active although its \
                 program is gone, and they can leave any program without internet access. To find \
                 out whether they block one: rewall why <program>.",
            )
            .to_owned(),
        _ => tr!(
            lang,
            "¡Atención! Hay {orphans} proveedores huérfanos: sus reglas siguen activas aunque su \
             programa ya no está, y pueden dejar sin red a cualquier programa. Para saber si \
             bloquean a uno: rewall why <programa>.",
            "Warning! There are {orphans} orphaned providers: their rules are still active \
             although their programs are gone, and they can leave any program without internet \
             access. To find out whether they block one: rewall why <program>."
        ),
    }
}

/// "472 filtros (456 persistentes)", "3 filtros persistentes".
fn persistent_filters(lang: Lang, all: usize, persistent: usize) -> String {
    match (all, persistent) {
        (_, 0) => filters(lang, all),
        (1, _) => lang
            .pick("1 filtro persistente", "1 persistent filter")
            .to_owned(),
        _ if all == persistent => tr!(
            lang,
            "{all} filtros persistentes",
            "{all} persistent filters"
        ),
        (_, 1) => tr!(
            lang,
            "{all} filtros (1 persistente)",
            "{all} filters (1 persistent)"
        ),
        _ => tr!(
            lang,
            "{all} filtros ({persistent} persistentes)",
            "{all} filters ({persistent} persistent)"
        ),
    }
}

/// Dónde están los filtros de un huérfano; `own` son sus subcapas. Va detrás de cuántos son.
fn orphan_place(lang: Lang, own: &[&SubLayerStatus]) -> String {
    match own {
        [] => String::new(),
        [s] => {
            let (name, weight) = (&s.name, weight(s.weight));
            if s.above_windows {
                tr!(
                    lang,
                    " en la subcapa «{name}», de peso {weight}, por encima de todas las de Windows",
                    " in the sublayer “{name}”, with weight {weight}, above all the Windows ones"
                )
            } else {
                tr!(
                    lang,
                    " en la subcapa «{name}», de peso {weight}",
                    " in the sublayer “{name}”, with weight {weight}"
                )
            }
        }
        many => {
            let n = many.len();
            let top = weight(many.iter().map(|s| s.weight).max().unwrap_or_default());
            tr!(
                lang,
                " en {n} subcapas (la más alta pesa {top})",
                " in {n} sublayers (the heaviest weighs {top})"
            )
        }
    }
}

/// Lo que se dice de un huérfano: sus objetos, dónde están y por qué no está instalado. `own`:
/// sus subcapas, en el orden del informe.
pub(crate) fn orphan(lang: Lang, p: &ProviderStatus, own: &[&SubLayerStatus]) -> String {
    let name = &p.name;
    let kind = kind(lang, p.owner.kind);
    let filters = persistent_filters(lang, p.filters, p.persistent_filters);
    let place = orphan_place(lang, own);
    let state = match p.owner.state {
        InstallState::NotInstalled => lang.pick(
            "Su programa NO está instalado",
            "Its program is NOT installed",
        ),
        _ => lang.pick(
            "Su programa probablemente ya no está instalado",
            "Its program is probably no longer installed",
        ),
    };
    let evidence = evidence_text(lang, &p.owner);
    let evidence = if evidence.is_empty() {
        evidence
    } else {
        format!(" ({evidence})")
    };
    format!("{name} ({kind}): {filters}{place}. {state}{evidence}.")
}

// --- Tablas -------------------------------------------------------------------------------------

pub(crate) fn sublayers_heading(lang: Lang) -> &'static str {
    lang.pick(
        "Subcapas, de más a menos peso (Windows las consulta en este orden)",
        "Sublayers, heaviest first (Windows checks them in this order)",
    )
}

pub(crate) fn weight_column(lang: Lang) -> &'static str {
    lang.pick("Peso", "Weight")
}

pub(crate) fn filters_column(lang: Lang) -> &'static str {
    lang.pick("Filtros", "Filters")
}

pub(crate) fn sublayer_column(lang: Lang) -> &'static str {
    lang.pick("Subcapa", "Sublayer")
}

pub(crate) fn owner_column(lang: Lang) -> &'static str {
    lang.pick("Dueño", "Owner")
}

pub(crate) fn provider_column(lang: Lang) -> &'static str {
    lang.pick("Proveedor", "Provider")
}

pub(crate) fn what_column(lang: Lang) -> &'static str {
    lang.pick(
        "Qué es y si sigue instalado",
        "What it is; still installed?",
    )
}

/// "instalado", "NO instalado"…
fn state(lang: Lang, owner: &OwnerStatus) -> &'static str {
    match owner.state {
        InstallState::Installed => lang.pick("instalado", "installed"),
        InstallState::NotInstalled => lang.pick("NO instalado", "NOT installed"),
        InstallState::ProbablyNotInstalled => {
            lang.pick("probablemente NO instalado", "probably NOT installed")
        }
        InstallState::Unknown => lang.pick("¿instalado?", "installed?"),
    }
}

fn kind(lang: Lang, kind: Option<ProductKind>) -> &'static str {
    match kind {
        Some(ProductKind::Firewall) => lang.pick("cortafuegos", "firewall"),
        Some(ProductKind::Vpn) => lang.pick("programa de VPN", "VPN program"),
        Some(ProductKind::Antivirus) => lang.pick("antivirus", "antivirus"),
        Some(ProductKind::Unknown) | None => lang.pick("programa", "program"),
    }
}

/// Lo de ReWALL y lo de Windows, en corto; `None` si es de otro programa.
fn own_or_windows(lang: Lang, category: OwnerCategory) -> Option<&'static str> {
    match category {
        OwnerCategory::Rewall => Some("ReWALL"),
        OwnerCategory::RewallTests => Some(lang.pick("tests de ReWALL", "ReWALL tests")),
        OwnerCategory::WindowsFirewall => {
            Some(lang.pick("Firewall de Windows", "Windows Firewall"))
        }
        OwnerCategory::Windows => Some("Windows"),
        OwnerCategory::ThirdParty => None,
    }
}

/// El dueño, en corto, para la tabla de subcapas: "Windows", "amwall: NO instalado"…
pub(crate) fn sublayer_owner(lang: Lang, owner: &OwnerStatus) -> String {
    match own_or_windows(lang, owner.category) {
        Some(name) => name.to_owned(),
        None => format!("{}: {}", owner.name.text(lang), state(lang, owner)),
    }
}

/// Qué es un proveedor, para su tabla: "cortafuegos: NO instalado"…
pub(crate) fn provider_owner(lang: Lang, owner: &OwnerStatus) -> String {
    match own_or_windows(lang, owner.category) {
        Some(name) => name.to_owned(),
        None => format!("{}: {}", kind(lang, owner.kind), state(lang, owner)),
    }
}

/// La subcapa de Windows que más pesa (`top`) y las de otros programas que pesan más (`above`).
pub(crate) fn above_windows(lang: Lang, top: u16, above: &[&SubLayerStatus]) -> String {
    let top = weight(top);
    let names: Vec<String> = above
        .iter()
        .map(|s| {
            let (name, weight) = (&s.name, weight(s.weight));
            tr!(lang, "«{name}» ({weight})", "“{name}” ({weight})")
        })
        .collect();
    let names = names.join(", ");
    match above.len() {
        0 => tr!(
            lang,
            "La subcapa de Windows con más peso pesa {top}; ninguna de otro programa pesa más.",
            "The heaviest Windows sublayer weighs {top}; none from another program weighs more."
        ),
        1 => tr!(
            lang,
            "La subcapa de Windows con más peso pesa {top}. Por encima: {names}. Un bloqueo duro en \
             ella no lo puede anular ninguna regla de Windows.",
            "The heaviest Windows sublayer weighs {top}. Above it: {names}. No Windows rule can \
             override a hard block in it."
        ),
        _ => tr!(
            lang,
            "La subcapa de Windows con más peso pesa {top}. Por encima: {names}. Un bloqueo duro en \
             ellas no lo puede anular ninguna regla de Windows.",
            "The heaviest Windows sublayer weighs {top}. Above it: {names}. No Windows rule can \
             override a hard block in them."
        ),
    }
}

pub(crate) fn providers_heading(lang: Lang) -> &'static str {
    lang.pick(
        "Proveedores de otros programas, por el peso de su subcapa más alta",
        "Providers from other programs, by the weight of their heaviest sublayer",
    )
}

pub(crate) fn only_windows_providers(lang: Lang) -> &'static str {
    lang.pick(
        "Ninguno: todos son de Windows.",
        "None: they are all from Windows.",
    )
}

pub(crate) fn windows_providers(lang: Lang, providers: usize, filters: usize) -> String {
    let filters = super::filters(lang, filters);
    match providers {
        1 => tr!(
            lang,
            "Y 1 proveedor de Windows y de su Firewall, con {filters}.",
            "Plus 1 provider from Windows and Windows Firewall, with {filters}."
        ),
        _ => tr!(
            lang,
            "Y {providers} proveedores de Windows y de su Firewall, con {filters}.",
            "Plus {providers} providers from Windows and Windows Firewall, with {filters}."
        ),
    }
}

pub(crate) fn orphan_mark(lang: Lang) -> &'static str {
    lang.pick(
        "! = huérfano: de un programa que ya no está instalado (o probablemente no).",
        "! = orphaned: from a program that is no longer installed (or probably not).",
    )
}

// --- Empates de peso ----------------------------------------------------------------------------

pub(crate) fn ties_heading(lang: Lang) -> &'static str {
    lang.pick("Empates de peso", "Weight ties")
}

pub(crate) fn no_ties(lang: Lang) -> &'static str {
    lang.pick(
        "Ninguno: cada subcapa tiene un peso distinto.",
        "None: each sublayer has a different weight.",
    )
}

pub(crate) fn ties_warning(lang: Lang) -> &'static str {
    lang.pick(
        "Windows no garantiza en qué orden consulta las subcapas que pesan lo mismo: si una \
         permite y otra bloquea, el resultado puede cambiar.",
        "Windows does not guarantee the order in which it checks sublayers that weigh the same: if \
         one allows and another blocks, the outcome can change.",
    )
}

/// "0x0002: «a» y «b»."
pub(crate) fn tie(lang: Lang, tie: &WeightTie) -> String {
    let names: Vec<String> = tie
        .sublayers
        .iter()
        .map(|name| tr!(lang, "«{name}»", "“{name}”"))
        .collect();
    format!("{}: {}.", weight(tie.weight), lang.join(&names))
}

// --- Recogida de eventos ------------------------------------------------------------------------

pub(crate) fn events_heading(lang: Lang) -> &'static str {
    lang.pick("Recogida de eventos", "Event collection")
}

pub(crate) fn events(lang: Lang, events: Option<&EventCollection>) -> String {
    match events {
        Some(EventCollection::On { keywords }) if keywords.is_empty() => lang
            .pick(
                "Activa: WFP registra los descartes, y rewall why --last puede explicarlos.",
                "On: WFP records drops, and rewall why --last can explain them.",
            )
            .to_owned(),
        Some(EventCollection::On { keywords }) => {
            let keywords = keywords.join(", ");
            tr!(
                lang,
                "Activa: WFP registra los descartes, con palabras clave que no son las de fábrica \
                 ({keywords}).",
                "On: WFP records drops, with keywords that are not the default ones ({keywords})."
            )
        }
        Some(EventCollection::Off) => lang
            .pick(
                "APAGADA: WFP no registra los descartes, así que rewall why --last y rewall why \
                 --watch no tendrán nada que explicar; rewall why <programa> sigue funcionando, \
                 porque no usa eventos. Para activarla, en una consola de administrador: netsh wfp \
                 set options netevents=on",
                "OFF: WFP does not record drops, so rewall why --last and rewall why --watch will \
                 have nothing to explain; rewall why <program> still works, because it does not \
                 use events. To turn it on, in an administrator console: netsh wfp set options \
                 netevents=on",
            )
            .to_owned(),
        Some(EventCollection::Unknown { reason }) => events_unknown(lang, reason),
        Some(EventCollection::NotChecked) | None => lang
            .pick(
                "No se comprueba en una copia: es algo de este PC. Ejecuta rewall status sin \
                 --state en una consola de administrador.",
                "Not checked in a copy: it is a setting of this PC. Run rewall status without \
                 --state in an administrator console.",
            )
            .to_owned(),
    }
}

fn events_unknown(lang: Lang, reason: &WfpReason) -> String {
    let reason = reason.text(lang);
    let reason = reason.trim_end_matches('.');
    tr!(
        lang,
        "No se pudo comprobar: {reason}.",
        "Could not be checked: {reason}."
    )
}

// --- Historial ----------------------------------------------------------------------------------

pub(crate) fn history_heading(lang: Lang) -> &'static str {
    lang.pick("Historial de bloqueos", "Block history")
}

pub(crate) fn history_problem(lang: Lang, problem: &HistoryProblem) -> String {
    match problem {
        HistoryProblem::Folder { why } => {
            let why = why.text(lang);
            tr!(
                lang,
                "no se usa la carpeta de datos de ReWALL (%ProgramData%\\ReWALL): {why}",
                "the ReWALL data folder (%ProgramData%\\ReWALL) is not used: {why}"
            )
        }
        HistoryProblem::Disk { reason } => reason.text(lang),
    }
}

pub(crate) fn ui_unheld_heading(lang: Lang) -> &'static str {
    lang.pick("La interfaz", "The interface")
}

pub(crate) fn ui_unheld(lang: Lang) -> &'static str {
    lang.pick(
        "El servicio no ha podido abrir rewall-ui.exe: no está, o otro programa lo tiene abierto en \
         exclusiva. Mientras tanto puede que no se pueda silenciar ni arrancar la interfaz. Se sigue \
         intentando.",
        "The service could not open rewall-ui.exe: it is missing, or another program holds it \
         exclusively. Meanwhile muting, or starting the interface, may not work. It keeps trying.",
    )
}

pub(crate) fn history(lang: Lang, history: &HistoryStatus) -> Vec<String> {
    let HistoryStatus {
        problem,
        damaged,
        lost,
    } = history;
    let mut lines = vec![match problem {
        None => lang
            .pick(
                "Se guarda en el disco: 30 días o 10 MB, lo que llegue antes.",
                "Saved on disk: 30 days or 10 MB, whichever comes first.",
            )
            .to_owned(),
        Some(problem) => {
            let why = history_problem(lang, problem);
            let why = why.trim_end_matches('.');
            tr!(
                lang,
                "NO se guarda en el disco, así que se pierde al parar el servicio: {why}.",
                "NOT saved on disk, so it is lost when the service stops: {why}."
            )
        }
    }];
    if *damaged > 0 {
        lines.push(tr!(
            lang,
            "Partes que no se pudieron leer: {damaged}.",
            "Parts that could not be read: {damaged}."
        ));
    }
    if *lost > 0 {
        lines.push(tr!(
            lang,
            "Bloqueos que no se han guardado porque no cabían: {lost}.",
            "Blocks not saved because there was no room for them: {lost}."
        ));
    }
    lines
}

// --- Notas --------------------------------------------------------------------------------------

pub(crate) fn copy_note(lang: Lang) -> &'static str {
    lang.pick(
        "Es una copia, no el estado de este PC: si siguen instalados los dueños se ha comprobado \
         en este PC, así que, si la copia es de otro equipo, puede no coincidir.",
        "This is a copy, not the state of this PC: whether the owners are still installed was \
         checked on this PC, so if the copy is from another computer, it may not match.",
    )
}

pub(crate) fn unchecked_owners_note(lang: Lang, owners: usize) -> String {
    match owners {
        1 => tr!(
            lang,
            "1 dueño no se comprobó: hay más de {MAX_CHECKED_OWNERS} proveedores y subcapas, y solo se \
             comprueban los que tienen más filtros. Sale como «no se sabe».",
            "1 owner was not checked: there are more than {MAX_CHECKED_OWNERS} providers and \
             sublayers, and only the ones with the most filters are checked. It is shown as \
             “installed?”."
        ),
        _ => tr!(
            lang,
            "{owners} dueños no se comprobaron: hay más de {MAX_CHECKED_OWNERS} proveedores y \
             subcapas, y solo se comprueban los que tienen más filtros. Salen como «no se sabe».",
            "{owners} owners were not checked: there are more than {MAX_CHECKED_OWNERS} providers \
             and sublayers, and only the ones with the most filters are checked. They are shown as \
             “installed?”."
        ),
    }
}

pub(crate) fn uncached_answers_note(lang: Lang, answers: usize) -> String {
    let mib = MAX_CACHED_BYTES / (1024 * 1024);
    match answers {
        1 => tr!(
            lang,
            "1 respuesta del sistema no cupo en la memoria del informe (como mucho {mib} MiB, \
             y {MAX_ENTRIES} por tipo de pregunta) y se preguntó cada vez: la foto trae rutas o \
             nombres anormalmente largos o muchísimos distintos.",
            "1 answer from the system did not fit in the report's memory (at most {mib} MiB, and \
             {MAX_ENTRIES} per type of question) and was asked for every time: the snapshot has \
             unusually long paths or names, or a huge number of different ones."
        ),
        _ => tr!(
            lang,
            "{answers} respuestas del sistema no cupieron en la memoria del informe (como mucho \
             {mib} MiB, y {MAX_ENTRIES} por tipo de pregunta) y se preguntaron cada vez: la foto \
             trae rutas o nombres anormalmente largos o muchísimos distintos.",
            "{answers} answers from the system did not fit in the report's memory (at most {mib} \
             MiB, and {MAX_ENTRIES} per type of question) and were asked for every time: the \
             snapshot has unusually long paths or names, or a huge number of different ones."
        ),
    }
}
