//! `rewall status` (requisitos R09 y R10): qué cortafuegos, VPN y antivirus tienen objetos en
//! WFP, cuántos filtros tiene cada uno, si su programa sigue instalado y en qué orden los
//! consulta Windows (las subcapas, de más a menos peso). Avisa de los **huérfanos** (lo que dejó
//! un programa que ya no está, como amwall) antes de que un programa se quede sin red, de los
//! empates de peso y de si WFP registra los descartes.
//!
//! [`status_report`] lo calcula sobre una foto de WFP y [`render_status_text`] lo pinta en el
//! idioma que se le pida, con las frases de `texts/status.rs`. El informe ([`StatusReport`]) son
//! datos, sin frases en ningún idioma, y es serializable, para el servicio; el de `--json`, con los
//! textos redactados, sale de [`render_status_json`].

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use rewall_model::{
    EventCollectionStatus, FolderProblem, Key, Lang, ProbeReason, SubLayer, SystemProbe, WfpReason,
    WfpSnapshot,
};
use serde::{Deserialize, Serialize};

use crate::cache::{CachedProbe, Unchecked};
use crate::diagnosis::{InstallState, OwnerCategory, OwnerStatus};
use crate::json::StatusJson;
use crate::owner::{assess_provider, assess_sublayer, is_windows_sublayer};
use crate::text::{display_text, json_for_terminal};
use crate::texts::{status as texts, summary::notes_heading, weight};

/// Como mucho se comprueban con consultas al sistema los dueños de estos proveedores y subcapas
/// sin proveedor (los que tienen más filtros, primero); los demás quedan "no se sabe". Un PC
/// normal tiene unas decenas; un estado con miles no debe provocar miles de consultas (revisión
/// de seguridad del prompt 13).
pub const MAX_CHECKED_OWNERS: usize = 256;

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
    /// Del servicio de ReWALL, que lee WFP de este PC.
    Service,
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
    Unknown { reason: WfpReason },
    /// No se comprueba: es una copia, no el estado de este PC.
    NotChecked,
}

impl EventCollection {
    /// Lo que dice WFP de su recogida.
    pub fn of(status: &EventCollectionStatus) -> Self {
        match status.is_collecting() {
            Some(true) => Self::On {
                keywords: if status.has_default_keywords() {
                    Vec::new()
                } else {
                    status.keyword_names()
                },
            },
            Some(false) => Self::Off,
            None => Self::Unknown {
                reason: WfpReason::NoOptionValue,
            },
        }
    }
}

/// Cómo está el historial de bloqueos del servicio.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryStatus {
    /// Por qué no se guarda en el disco: está solo en memoria, y se pierde al parar el servicio.
    pub problem: Option<HistoryProblem>,
    /// Las partes que no se pudieron leer al arrancar (una línea cortada por un apagón, por ejemplo).
    pub damaged: u64,
    /// Los bloqueos que no se han guardado porque no cabían.
    pub lost: u64,
}

/// Por qué no se guarda el historial en el disco.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HistoryProblem {
    /// Su carpeta no es de fiar, o no se puede usar: no se toca.
    Folder { why: FolderProblem },
    /// No se puede leer o escribir (el disco lleno, por ejemplo). Se sigue intentando.
    Disk { reason: ProbeReason },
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
    /// El historial del servicio. `None` si no se le ha preguntado.
    #[serde(default)]
    pub history: Option<HistoryStatus>,
    /// El servicio no ha podido abrir `rewall-ui.exe` (no está, o la tienen en exclusiva): mientras
    /// tanto puede que no se pueda silenciar ni arrancar la interfaz. `false` si no se le ha preguntado.
    #[serde(default)]
    pub ui_unheld: bool,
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

/// El nombre por el que se ordena.
fn sort_name(name: &str) -> String {
    rewall_model::work::charge(name.len());
    name.to_lowercase()
}

/// El dueño sin sus pruebas: el nombre, la categoría y el estado.
fn without_evidence(owner: &OwnerStatus) -> OwnerStatus {
    OwnerStatus {
        name: owner.name.clone(),
        category: owner.category,
        kind: owner.kind,
        identified_by: owner.identified_by.clone(),
        state: owner.state,
        evidence: Vec::new(),
    }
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
    // La clave, con el nombre en minúsculas, se calcula una vez por elemento (auditoría de la
    // fase 2, F-e8dfba54e0).
    providers.sort_by_cached_key(|p| {
        (
            std::cmp::Reverse(p.top_weight),
            std::cmp::Reverse(p.filters),
            sort_name(&p.name),
        )
    });

    // El primero de cada clave, como haría buscarlo en orden.
    let mut provider_index: HashMap<&Key, &ProviderStatus> = HashMap::new();
    for p in &providers {
        provider_index.entry(&p.key).or_insert(p);
    }
    // Las subcapas repetidas se quedan con la primera, como los proveedores.
    let mut sublayer_keys: HashSet<&Key> = HashSet::new();
    let unique_sublayers: Vec<&SubLayer> = snapshot
        .sublayers()
        .iter()
        .filter(|s| sublayer_keys.insert(&s.key))
        .collect();
    // Solo las primeras MAX_CHECKED_OWNERS subcapas con proveedor copian las pruebas de su dueño:
    // copiarlas en cada una gastaría memoria sin límite (auditoría de la fase 2, F-a3d869a183).
    let mut inherited = 0usize;
    let mut sublayers: Vec<SubLayerStatus> = unique_sublayers
        .iter()
        .map(|&s| {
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
                    |p| {
                        inherited += 1;
                        if inherited <= MAX_CHECKED_OWNERS {
                            p.owner.clone()
                        } else {
                            without_evidence(&p.owner)
                        }
                    },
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
    // La clave, con el nombre en minúsculas, se calcula una vez por elemento (auditoría de la
    // fase 2, F-e8dfba54e0).
    sublayers.sort_by_cached_key(|p| {
        (
            std::cmp::Reverse(p.weight),
            std::cmp::Reverse(p.filters),
            sort_name(&p.name),
        )
    });

    let mut by_weight: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    for s in unique_sublayers {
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
        history: None,
        ui_unheld: false,
        unchecked_owners,
        uncached_answers: usize::try_from(cached.not_stored()).unwrap_or(usize::MAX),
    }
}

/// El informe como JSON legible, con los textos en el idioma `lang`, sin salto de línea al final y
/// apto para una consola.
pub fn render_status_json(report: &StatusReport, lang: Lang) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&StatusJson::new(report, lang))
        .map(|json| json_for_terminal(&json))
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

/// `true` si es de Windows o de su Firewall.
fn is_windows(owner: &OwnerStatus) -> bool {
    matches!(
        owner.category,
        OwnerCategory::Windows | OwnerCategory::WindowsFirewall
    )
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

/// El informe como texto en el idioma `lang`, terminado en salto de línea.
pub fn render_status_text(report: &StatusReport, lang: Lang) -> String {
    let mut out = String::new();
    paragraph(&mut out, "", &texts::title(lang, &report.source));

    // Huérfanos, lo primero.
    out.push('\n');
    let orphans: Vec<&ProviderStatus> = report.providers.iter().filter(|p| p.orphan).collect();
    if orphans.is_empty() {
        paragraph(&mut out, "  ", texts::no_orphans(lang));
    } else {
        paragraph(&mut out, "  ", &texts::orphans_warning(lang, orphans.len()));
        // Las subcapas de cada proveedor, sin recorrerlas todas por cada huérfano.
        let mut by_provider: HashMap<&Key, Vec<&SubLayerStatus>> = HashMap::new();
        for s in &report.sublayers {
            if let Some(k) = &s.provider_key {
                by_provider.entry(k).or_default().push(s);
            }
        }
        for p in &orphans {
            let own = by_provider.get(&p.key).map_or(&[][..], Vec::as_slice);
            paragraph(&mut out, "    - ", &texts::orphan(lang, p, own));
        }
    }

    // Subcapas.
    heading(&mut out, texts::sublayers_heading(lang));
    let _ = writeln!(
        out,
        "    {:<6}  {:>7}  {:<NAME_WIDTH$}  {}",
        texts::weight_column(lang),
        texts::filters_column(lang),
        texts::sublayer_column(lang),
        texts::owner_column(lang)
    );
    let owner_width = TEXT_WIDTH.saturating_sub(4 + 6 + 2 + 7 + 2 + NAME_WIDTH + 2);
    for s in &report.sublayers {
        let mark = if s.orphan { "!" } else { " " };
        let _ = writeln!(
            out,
            "  {mark} {:<6}  {:>7}  {:<NAME_WIDTH$}  {}",
            weight(s.weight),
            s.filters,
            cell(&s.name, NAME_WIDTH),
            cell(&texts::sublayer_owner(lang, &s.owner), owner_width.max(12))
        );
    }
    if let Some(top) = report.top_windows_weight {
        let above: Vec<&SubLayerStatus> = report
            .sublayers
            .iter()
            .filter(|s| s.above_windows)
            .collect();
        out.push('\n');
        paragraph(&mut out, "    ", &texts::above_windows(lang, top, &above));
    }

    // Proveedores: los de otros programas, uno a uno; los de Windows, juntos.
    heading(&mut out, texts::providers_heading(lang));
    let (windows, others): (Vec<&ProviderStatus>, Vec<&ProviderStatus>) =
        report.providers.iter().partition(|p| is_windows(&p.owner));
    if others.is_empty() {
        paragraph(&mut out, "    ", texts::only_windows_providers(lang));
    } else {
        let _ = writeln!(
            out,
            "    {:>7}  {:<NAME_WIDTH$}  {}",
            texts::filters_column(lang),
            texts::provider_column(lang),
            texts::what_column(lang)
        );
        let owner_width = TEXT_WIDTH.saturating_sub(4 + 7 + 2 + NAME_WIDTH + 2);
        for p in &others {
            let mark = if p.orphan { "!" } else { " " };
            let _ = writeln!(
                out,
                "  {mark} {:>7}  {:<NAME_WIDTH$}  {}",
                p.filters,
                cell(&p.name, NAME_WIDTH),
                cell(&texts::provider_owner(lang, &p.owner), owner_width.max(12))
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
            &texts::windows_providers(lang, windows.len(), filters),
        );
    }
    if !orphans.is_empty() {
        out.push('\n');
        paragraph(&mut out, "    ", texts::orphan_mark(lang));
    }

    // Empates.
    heading(&mut out, texts::ties_heading(lang));
    if report.ties.is_empty() {
        paragraph(&mut out, "    ", texts::no_ties(lang));
    } else {
        paragraph(&mut out, "    ", texts::ties_warning(lang));
        for tie in &report.ties {
            paragraph(&mut out, "    - ", &texts::tie(lang, tie));
        }
    }

    // Recogida de eventos (R09).
    heading(&mut out, texts::events_heading(lang));
    paragraph(
        &mut out,
        "    ",
        &texts::events(lang, report.events.as_ref()),
    );

    // Lo que el servicio no consigue proteger (I56).
    if report.ui_unheld {
        heading(&mut out, texts::ui_unheld_heading(lang));
        paragraph(&mut out, "    ", texts::ui_unheld(lang));
    }

    // Historial del servicio (R17).
    if let Some(history) = &report.history {
        heading(&mut out, texts::history_heading(lang));
        for line in texts::history(lang, history) {
            paragraph(&mut out, "    ", &line);
        }
    }

    let mut notes: Vec<String> = Vec::new();
    if let StateSource::Copy { .. } = report.source {
        notes.push(texts::copy_note(lang).to_owned());
    }
    if report.unchecked_owners > 0 {
        notes.push(texts::unchecked_owners_note(lang, report.unchecked_owners));
    }
    if report.uncached_answers > 0 {
        notes.push(texts::uncached_answers_note(lang, report.uncached_answers));
    }
    if !notes.is_empty() {
        heading(&mut out, notes_heading(lang));
        for note in &notes {
            paragraph(&mut out, "    - ", note);
        }
    }
    out
}
