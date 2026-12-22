//! `rewall status` (requisitos R09 y R10): qué cortafuegos, VPN y antivirus tienen objetos en
//! WFP, cuántos filtros tiene cada uno, si su programa sigue instalado y en qué orden los
//! consulta Windows (las subcapas, de más a menos peso). Avisa de los **huérfanos** (lo que dejó
//! un programa que ya no está, como amwall) antes de que un programa se quede sin red, de los
//! empates de peso y de si WFP registra los descartes.
//!
//! [`status_report`] lo calcula sobre una foto de WFP y [`render_status_text`] lo pinta en
//! español; el informe ([`StatusReport`]) es serializable, para `--json` y el servicio.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use rewall_model::{Key, Lang, ProbeReason, SubLayer, SystemProbe, WfpSnapshot};
use serde::{Deserialize, Serialize};

use crate::cache::{CachedProbe, MAX_CACHED_BYTES, MAX_ENTRIES, Unchecked};
use crate::diagnosis::{InstallState, OwnerCategory, OwnerStatus, ProductKind};
use crate::json::StatusJson;
use crate::owner::{assess_provider, assess_sublayer, is_windows_sublayer};
use crate::text::{display_text, json_for_terminal};
use crate::texts::owner::evidence_phrase;

/// Como mucho se comprueban con consultas al sistema los dueños de estos proveedores y subcapas
/// sin proveedor (los que tienen más filtros, primero); los demás quedan "no se sabe". Un PC
/// normal tiene unas decenas; un estado con miles no debe provocar miles de consultas (revisión
/// de seguridad del prompt 13).
pub const MAX_CHECKED_OWNERS: usize = 256;

/// Los textos de este módulo siguen fijos en español hasta el prompt 19, así que los que pide a
/// `texts` van en el mismo idioma.
const LANG: Lang = Lang::Es;

/// Ancho total del texto, como el del diagnóstico.
const TEXT_WIDTH: usize = 76;
/// Columna del nombre en las tablas.
const NAME_WIDTH: usize = 32;

/// De dónde sale el estado de WFP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StateSource {
    /// De este PC, en el momento (API de WFP).
    Live,
    /// De una copia de `netsh wfp show state`: el dueño se comprueba en este PC.
    Copy { file: String },
}

/// Si WFP registra los descartes (R09).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EventCollection {
    /// Activada. `keywords`: las palabras clave que no son de fábrica (vacío si son las de
    /// fábrica).
    On { keywords: Vec<String> },
    /// Apagada: WFP no guarda los descartes y `rewall why --last` no tiene nada que explicar.
    Off,
    /// No se pudo comprobar.
    Unknown { reason: String },
    /// No se comprueba: es una copia, no el estado de este PC.
    NotChecked,
}

/// El informe de `rewall status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    pub source: StateSource,
    /// Las subcapas, de más a menos peso (Windows las consulta en ese orden).
    pub sublayers: Vec<SubLayerStatus>,
    /// Los proveedores, por el peso de su subcapa más alta y, después, por sus filtros.
    pub providers: Vec<ProviderStatus>,
    /// Subcapas con el mismo peso: Windows no garantiza cuál consulta antes.
    pub ties: Vec<WeightTie>,
    /// La subcapa de Windows con más peso.
    pub top_windows_weight: Option<u16>,
    /// Si WFP registra los descartes; `None` si nadie lo ha comprobado.
    pub events: Option<EventCollection>,
    /// Dueños que no se comprobaron por pasar de [`MAX_CHECKED_OWNERS`].
    #[serde(default)]
    pub unchecked_owners: usize,
    /// Respuestas del sistema que no cupieron en la caché del informe
    /// ([`CachedProbe::not_stored`]) y se preguntaron cada vez.
    #[serde(default)]
    pub uncached_answers: usize,
}

/// Un proveedor: quién responde de unos objetos de WFP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderStatus {
    pub key: Key,
    pub name: String,
    /// El servicio de Windows que dijo tener al registrarse.
    pub service_name: Option<String>,
    /// Los filtros de los que responde (suyos o de sus subcapas, si no dicen proveedor).
    pub filters: usize,
    /// Cuántos de ellos son persistentes: Windows los vuelve a aplicar en cada arranque.
    pub persistent_filters: usize,
    /// Sus subcapas.
    pub sublayers: Vec<Key>,
    /// El peso de su subcapa más alta.
    pub top_weight: Option<u16>,
    /// Su dueño y si sigue instalado.
    pub owner: OwnerStatus,
    /// Es de otro programa que ya no está instalado (o probablemente no): lo que dejó al
    /// desinstalarse.
    pub orphan: bool,
}

/// Una subcapa: un grupo de filtros con un peso.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubLayerStatus {
    pub key: Key,
    pub name: String,
    pub weight: u16,
    pub provider_key: Option<Key>,
    /// Los filtros que tiene.
    pub filters: usize,
    /// Su dueño y si sigue instalado.
    pub owner: OwnerStatus,
    /// Es de Windows.
    pub windows: bool,
    /// Pesa más que todas las de Windows.
    pub above_windows: bool,
    /// Es de otro programa que ya no está instalado (o probablemente no).
    pub orphan: bool,
}

/// Subcapas con el mismo peso.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeightTie {
    pub weight: u16,
    /// Sus nombres, en el orden de la foto.
    pub sublayers: Vec<String>,
}

/// `true` si el dueño es otro programa que ya no está, o probablemente no.
fn is_orphan(owner: &OwnerStatus) -> bool {
    owner.category == OwnerCategory::ThirdParty
        && matches!(
            owner.state,
            InstallState::NotInstalled | InstallState::ProbablyNotInstalled
        )
}

/// Calcula el informe sobre una foto de WFP. El dueño de cada proveedor se comprueba con
/// `probe` (en este PC). `events` queda sin comprobar: lo pone quien puede preguntar a WFP.
///
/// Además del tope de consultas ([`MAX_CHECKED_OWNERS`]), el trabajo es lineal en el tamaño de
/// la foto: las subcapas y los filtros de cada proveedor salen de los índices de
/// [`WfpSnapshot`], y el proveedor de cada subcapa, de un mapa (auditoría de la fase 1,
/// F-9fc9003852: antes cada proveedor recorría la foto entera, también los que no se
/// comprueban).
pub fn status_report(
    snapshot: &WfpSnapshot,
    probe: &dyn SystemProbe,
    source: StateSource,
) -> StatusReport {
    let mut filters_by_sublayer: BTreeMap<&Key, usize> = BTreeMap::new();
    let mut filters_by_provider: BTreeMap<&Key, (usize, usize)> = BTreeMap::new();
    for filter in snapshot.filters() {
        *filters_by_sublayer.entry(&filter.sublayer_key).or_default() += 1;
        if let Some(key) = snapshot.effective_provider(filter) {
            let entry = filters_by_provider.entry(key).or_default();
            entry.0 += 1;
            if filter.is_persistent() {
                entry.1 += 1;
            }
        }
    }

    let top_windows_weight = snapshot
        .sublayers()
        .iter()
        .filter(|s| is_windows_sublayer(snapshot, s))
        .map(|s| s.weight)
        .max();

    // Las respuestas del sistema se recuerdan durante el informe, y solo se comprueban
    // MAX_CHECKED_OWNERS dueños: primero los proveedores con más filtros, después las subcapas
    // sin proveedor que tengan filtros.
    let cached = CachedProbe::new(probe);
    let unchecked = Unchecked(ProbeReason::TooManyOwners);
    // WFP no repite la clave de un proveedor, pero una copia manipulada puede traer miles con la
    // misma, y cada uno recorrería todos los filtros de esa clave: se queda el primero, como en
    // los índices de la foto (revisión de la rama, prompt 14d).
    let mut keys: HashSet<&Key> = HashSet::new();
    let unique: Vec<&rewall_model::Provider> = snapshot
        .providers()
        .iter()
        .filter(|p| keys.insert(&p.key))
        .collect();
    let mut by_filters = unique.clone();
    by_filters
        .sort_by_key(|p| std::cmp::Reverse(filters_by_provider.get(&p.key).map_or(0, |c| c.0)));
    let checked: HashSet<&Key> = by_filters
        .iter()
        .take(MAX_CHECKED_OWNERS)
        .map(|p| &p.key)
        .collect();
    let mut budget = MAX_CHECKED_OWNERS.saturating_sub(checked.len());
    let mut unchecked_owners = 0usize;
    let mut providers: Vec<ProviderStatus> = unique
        .into_iter()
        .map(|p| {
            let own: Vec<&SubLayer> = snapshot.sublayers_of_provider(&p.key).collect();
            let (filters, persistent_filters) =
                filters_by_provider.get(&p.key).copied().unwrap_or_default();
            let owner = if checked.contains(&p.key) {
                assess_provider(snapshot, p, &cached)
            } else {
                unchecked_owners += 1;
                assess_provider(snapshot, p, &unchecked)
            };
            ProviderStatus {
                key: p.key.clone(),
                name: p.name.clone(),
                service_name: p.service_name.clone(),
                filters,
                persistent_filters,
                sublayers: own.iter().map(|s| s.key.clone()).collect(),
                top_weight: own.iter().map(|s| s.weight).max(),
                orphan: is_orphan(&owner),
                owner,
            }
        })
        .collect();
    providers.sort_by(|a, b| {
        b.top_weight
            .cmp(&a.top_weight)
            .then(b.filters.cmp(&a.filters))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    // El primero de cada clave, como haría buscarlo en orden.
    let mut provider_index: HashMap<&Key, &ProviderStatus> = HashMap::new();
    for p in &providers {
        provider_index.entry(&p.key).or_insert(p);
    }
    let mut sublayers: Vec<SubLayerStatus> = snapshot
        .sublayers()
        .iter()
        .map(|s| {
            // El dueño de una subcapa con proveedor es el de su proveedor: ya está calculado.
            let owner = s
                .provider_key
                .as_ref()
                .and_then(|k| provider_index.get(k).copied())
                .map_or_else(
                    || {
                        if budget > 0 {
                            budget -= 1;
                            assess_sublayer(snapshot, s, &cached)
                        } else {
                            unchecked_owners += 1;
                            assess_sublayer(snapshot, s, &unchecked)
                        }
                    },
                    |p| p.owner.clone(),
                );
            let windows = is_windows_sublayer(snapshot, s);
            SubLayerStatus {
                key: s.key.clone(),
                name: s.name.clone(),
                weight: s.weight,
                provider_key: s.provider_key.clone(),
                filters: filters_by_sublayer.get(&s.key).copied().unwrap_or_default(),
                windows,
                above_windows: !windows && top_windows_weight.is_some_and(|top| s.weight > top),
                orphan: is_orphan(&owner),
                owner,
            }
        })
        .collect();
    sublayers.sort_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then(b.filters.cmp(&a.filters))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let mut by_weight: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    for s in snapshot.sublayers() {
        by_weight.entry(s.weight).or_default().push(s.name.clone());
    }
    let ties = by_weight
        .into_iter()
        .rev()
        .filter(|(_, names)| names.len() > 1)
        .map(|(weight, sublayers)| WeightTie { weight, sublayers })
        .collect();

    StatusReport {
        source,
        sublayers,
        providers,
        ties,
        top_windows_weight,
        events: None,
        unchecked_owners,
        uncached_answers: usize::try_from(cached.not_stored()).unwrap_or(usize::MAX),
    }
}

/// El informe como JSON legible, sin salto de línea al final y apto para una consola.
pub fn render_status_json(report: &StatusReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&StatusJson::new(report, LANG))
        .map(|json| json_for_terminal(&json))
}

/// `0xFFFE`.
fn weight_text(weight: u16) -> String {
    format!("{weight:#06X}")
}

/// Un nombre de fuera, limpio y recortado a `width` caracteres.
fn cell(text: &str, width: usize) -> String {
    let clean = display_text(text);
    let clean = clean.trim();
    if clean.chars().count() > width {
        let cut: String = clean.chars().take(width.saturating_sub(1)).collect();
        format!("{}…", cut.trim_end())
    } else {
        clean.to_owned()
    }
}

/// "instalado", "NO instalado"…
fn state_word(owner: &OwnerStatus) -> &'static str {
    match owner.state {
        InstallState::Installed => "instalado",
        InstallState::NotInstalled => "NO instalado",
        InstallState::ProbablyNotInstalled => "probablemente NO instalado",
        InstallState::Unknown => "¿instalado?",
    }
}

/// El dueño, en corto, para la tabla de subcapas: "Windows", "amwall: NO instalado"…
fn owner_cell(owner: &OwnerStatus) -> String {
    match owner.category {
        OwnerCategory::Rewall => "ReWALL".to_owned(),
        OwnerCategory::RewallTests => "tests de ReWALL".to_owned(),
        OwnerCategory::WindowsFirewall => "Firewall de Windows".to_owned(),
        OwnerCategory::Windows => "Windows".to_owned(),
        OwnerCategory::ThirdParty => format!("{}: {}", owner.name.text(LANG), state_word(owner)),
    }
}

/// `true` si es de Windows o de su Firewall.
fn is_windows(owner: &OwnerStatus) -> bool {
    matches!(
        owner.category,
        OwnerCategory::Windows | OwnerCategory::WindowsFirewall
    )
}

fn kind_word(kind: Option<ProductKind>) -> &'static str {
    match kind {
        Some(ProductKind::Firewall) => "cortafuegos",
        Some(ProductKind::Vpn) => "programa de VPN",
        Some(ProductKind::Antivirus) => "antivirus",
        Some(ProductKind::Unknown) | None => "programa",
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

/// Parte un texto en líneas de como mucho `width` caracteres, por los espacios.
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

/// Un párrafo con sangría francesa: `lead` delante de la primera línea.
fn paragraph(out: &mut String, lead: &str, text: &str) {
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

fn heading(out: &mut String, text: &str) {
    out.push('\n');
    let _ = writeln!(out, "  {text}");
}

/// Lo que se dice de un huérfano: sus objetos, dónde están y por qué no está instalado. `own`:
/// sus subcapas, en el orden del informe.
fn orphan_text(p: &ProviderStatus, own: &[&SubLayerStatus]) -> String {
    let mut text = format!(
        "{} ({}): {}",
        p.name,
        kind_word(p.owner.kind),
        plural(p.filters, "1 filtro", "{} filtros")
    );
    if p.persistent_filters == p.filters && p.filters > 0 {
        text.push_str(if p.filters == 1 {
            " persistente"
        } else {
            " persistentes"
        });
    } else if p.persistent_filters > 0 {
        let _ = write!(
            text,
            " ({})",
            plural(p.persistent_filters, "1 persistente", "{} persistentes")
        );
    }
    match own {
        [] => {}
        [s] => {
            let _ = write!(
                text,
                " en la subcapa «{}», de peso {}",
                s.name,
                weight_text(s.weight)
            );
            if s.above_windows {
                text.push_str(", por encima de todas las de Windows");
            }
        }
        many => {
            let _ = write!(text, " en {} subcapas", many.len());
            if let Some(top) = many.iter().map(|s| s.weight).max() {
                let _ = write!(text, " (la más alta pesa {})", weight_text(top));
            }
        }
    }
    let mut phrases: Vec<String> = Vec::new();
    for phrase in p
        .owner
        .evidence
        .iter()
        .filter_map(|e| evidence_phrase(LANG, e))
    {
        if !phrases.contains(&phrase) {
            phrases.push(phrase);
        }
    }
    let state = match p.owner.state {
        InstallState::NotInstalled => "NO está instalado",
        _ => "probablemente ya no está instalado",
    };
    let _ = write!(text, ". Su programa {state}");
    if !phrases.is_empty() {
        let joined = match phrases.as_slice() {
            [one] => one.clone(),
            [rest @ .., last] => format!("{} y {last}", rest.join(", ")),
            [] => String::new(),
        };
        let _ = write!(text, " ({joined})");
    }
    text.push('.');
    text
}

/// El informe como texto en español, terminado en salto de línea.
pub fn render_status_text(report: &StatusReport) -> String {
    let mut out = String::new();
    match &report.source {
        StateSource::Live => out.push_str("Estado de WFP en este PC.\n"),
        StateSource::Copy { file } => {
            paragraph(
                &mut out,
                "",
                &format!("Estado de WFP de la copia «{file}»."),
            );
        }
    }

    // Huérfanos, lo primero.
    let orphans: Vec<&ProviderStatus> = report.providers.iter().filter(|p| p.orphan).collect();
    if orphans.is_empty() {
        out.push('\n');
        paragraph(
            &mut out,
            "  ",
            "Sin huérfanos: ningún proveedor es de un programa que ya no esté instalado.",
        );
    } else {
        out.push('\n');
        paragraph(
            &mut out,
            "  ",
            &format!(
                "¡Atención! {}: sus reglas siguen activas aunque su programa ya no está, y \
                 pueden dejar sin red a cualquier programa. Para saber si bloquean a uno: \
                 rewall why <programa>.",
                plural(
                    orphans.len(),
                    "Hay 1 proveedor huérfano",
                    "Hay {} proveedores huérfanos"
                )
            ),
        );
        // Las subcapas de cada proveedor, sin recorrerlas todas por cada huérfano.
        let mut by_provider: HashMap<&Key, Vec<&SubLayerStatus>> = HashMap::new();
        for s in &report.sublayers {
            if let Some(k) = &s.provider_key {
                by_provider.entry(k).or_default().push(s);
            }
        }
        for p in &orphans {
            let own = by_provider.get(&p.key).map_or(&[][..], Vec::as_slice);
            paragraph(&mut out, "    - ", &orphan_text(p, own));
        }
    }

    // Subcapas.
    heading(
        &mut out,
        "Subcapas, de más a menos peso (Windows las consulta en este orden)",
    );
    let _ = writeln!(
        out,
        "    {:<6}  {:>7}  {:<NAME_WIDTH$}  Dueño",
        "Peso", "Filtros", "Subcapa"
    );
    let owner_width = TEXT_WIDTH.saturating_sub(4 + 6 + 2 + 7 + 2 + NAME_WIDTH + 2);
    for s in &report.sublayers {
        let mark = if s.orphan { "!" } else { " " };
        let _ = writeln!(
            out,
            "  {mark} {:<6}  {:>7}  {:<NAME_WIDTH$}  {}",
            weight_text(s.weight),
            s.filters,
            cell(&s.name, NAME_WIDTH),
            cell(&owner_cell(&s.owner), owner_width.max(12))
        );
    }
    if let Some(top) = report.top_windows_weight {
        let above: Vec<&SubLayerStatus> = report
            .sublayers
            .iter()
            .filter(|s| s.above_windows)
            .collect();
        let text = if above.is_empty() {
            format!(
                "La subcapa de Windows con más peso pesa {}; ninguna de otro programa pesa más.",
                weight_text(top)
            )
        } else {
            format!(
                "La subcapa de Windows con más peso pesa {}. Por encima: {}. Un bloqueo duro en \
                 {} no lo puede anular ninguna regla de Windows.",
                weight_text(top),
                above
                    .iter()
                    .map(|s| format!("«{}» ({})", s.name, weight_text(s.weight)))
                    .collect::<Vec<_>>()
                    .join(", "),
                if above.len() == 1 { "ella" } else { "ellas" }
            )
        };
        out.push('\n');
        paragraph(&mut out, "    ", &text);
    }

    // Proveedores: los de otros programas, uno a uno; los de Windows, juntos.
    heading(
        &mut out,
        "Proveedores de otros programas, por el peso de su subcapa más alta",
    );
    let (windows, others): (Vec<&ProviderStatus>, Vec<&ProviderStatus>) =
        report.providers.iter().partition(|p| is_windows(&p.owner));
    if others.is_empty() {
        paragraph(&mut out, "    ", "Ninguno: todos son de Windows.");
    } else {
        let _ = writeln!(
            out,
            "    {:>7}  {:<NAME_WIDTH$}  Qué es y si sigue instalado",
            "Filtros", "Proveedor"
        );
        let owner_width = TEXT_WIDTH.saturating_sub(4 + 7 + 2 + NAME_WIDTH + 2);
        for p in &others {
            let mark = if p.orphan { "!" } else { " " };
            let what = match p.owner.category {
                OwnerCategory::Rewall => "ReWALL".to_owned(),
                OwnerCategory::RewallTests => "tests de ReWALL".to_owned(),
                _ => format!("{}: {}", kind_word(p.owner.kind), state_word(&p.owner)),
            };
            let _ = writeln!(
                out,
                "  {mark} {:>7}  {:<NAME_WIDTH$}  {}",
                p.filters,
                cell(&p.name, NAME_WIDTH),
                cell(&what, owner_width.max(12))
            );
        }
    }
    if !windows.is_empty() {
        let filters: usize = windows.iter().map(|p| p.filters).sum();
        if !others.is_empty() {
            out.push('\n');
        }
        paragraph(
            &mut out,
            "    ",
            &format!(
                "Y {} de Windows y de su Firewall, con {}.",
                plural(windows.len(), "1 proveedor", "{} proveedores"),
                plural(filters, "1 filtro", "{} filtros")
            ),
        );
    }
    if report.providers.iter().any(|p| p.orphan) {
        out.push('\n');
        paragraph(
            &mut out,
            "    ",
            "! = huérfano: de un programa que ya no está instalado (o probablemente no).",
        );
    }

    // Empates.
    heading(&mut out, "Empates de peso");
    if report.ties.is_empty() {
        paragraph(
            &mut out,
            "    ",
            "Ninguno: cada subcapa tiene un peso distinto.",
        );
    } else {
        paragraph(
            &mut out,
            "    ",
            "Windows no garantiza en qué orden consulta las subcapas que pesan lo mismo: si \
             una permite y otra bloquea, el resultado puede cambiar.",
        );
        for tie in &report.ties {
            let names: Vec<String> = tie.sublayers.iter().map(|n| format!("«{n}»")).collect();
            let joined = match names.as_slice() {
                [rest @ .., last] if !rest.is_empty() => format!("{} y {last}", rest.join(", ")),
                _ => names.join(""),
            };
            paragraph(
                &mut out,
                "    - ",
                &format!("{}: {joined}.", weight_text(tie.weight)),
            );
        }
    }

    // Recogida de eventos (R09).
    heading(&mut out, "Recogida de eventos");
    let events = match &report.events {
        Some(EventCollection::On { keywords }) if keywords.is_empty() => {
            "Activa: WFP registra los descartes, y rewall why --last puede explicarlos.".to_owned()
        }
        Some(EventCollection::On { keywords }) => format!(
            "Activa: WFP registra los descartes, con palabras clave que no son las de fábrica \
             ({}).",
            keywords.join(", ")
        ),
        Some(EventCollection::Off) => "APAGADA: WFP no registra los descartes, así que rewall \
             why --last y rewall why --watch no tendrán nada que explicar; rewall why \
             <programa> sigue funcionando, porque no usa eventos. Para activarla, en una consola \
             de administrador: netsh wfp set options netevents=on"
            .to_owned(),
        Some(EventCollection::Unknown { reason }) => {
            format!("No se pudo comprobar: {}.", reason.trim_end_matches('.'))
        }
        Some(EventCollection::NotChecked) | None => "No se comprueba en una copia: es algo de \
             este PC. Ejecuta rewall status sin --state en una consola de administrador."
            .to_owned(),
    };
    paragraph(&mut out, "    ", &events);

    let mut notes: Vec<String> = Vec::new();
    if let StateSource::Copy { .. } = report.source {
        notes.push(
            "Es una copia, no el estado de este PC: si siguen instalados los dueños se ha \
             comprobado en este PC, así que, si la copia es de otro equipo, puede no coincidir."
                .to_owned(),
        );
    }
    if report.unchecked_owners > 0 {
        notes.push(format!(
            "{} no se comprobaron: hay más de {MAX_CHECKED_OWNERS} proveedores y subcapas, y \
             solo se comprueban los que tienen más filtros. Salen como «no se sabe».",
            plural(report.unchecked_owners, "1 dueño", "{} dueños")
        ));
    }
    if report.uncached_answers > 0 {
        notes.push(format!(
            "{} del sistema no cupieron en la memoria del informe (como mucho {} MiB, y {} por \
             tipo de pregunta) y se preguntaron cada vez: la foto trae rutas o nombres \
             anormalmente largos o muchísimos distintos.",
            plural(report.uncached_answers, "1 respuesta", "{} respuestas"),
            MAX_CACHED_BYTES / (1024 * 1024),
            MAX_ENTRIES
        ));
    }
    if !notes.is_empty() {
        heading(&mut out, "Notas");
        for note in &notes {
            paragraph(&mut out, "    - ", note);
        }
    }
    out
}
