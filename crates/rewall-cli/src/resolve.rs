//! De lo que escribe el usuario (`java`, `curl.exe`, `C:\…\java.exe`) al programa que entiende
//! WFP: su ruta NT (`\device\harddiskvolume2\…`).
//!
//! - Una ruta NT se usa tal cual; una ruta normal, relativa o absoluta, se traduce (tiene que
//!   existir en este PC).
//! - Un nombre se busca como lo haría Windows: primero en el `PATH` (lo que ejecuta la consola)
//!   y en "App Paths" (lo que abre `Win+R`). Si eso da un solo programa, es ese; si da varios,
//!   el usuario elige con la ruta. Si no da ninguno, se busca entre los programas de las reglas
//!   de WFP (condiciones `ALE_APP_ID`) y de los descartes recientes, con la misma regla.
//! - Los otros programas que se llaman igual y no se eligieron se citan en una nota.

use std::collections::{BTreeSet, HashMap};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use rewall_diag::app_id_key;
use rewall_model::{NetEvent, ProbeReason, WfpSnapshot, wellknown as wk};

use crate::system::System;

/// Como mucho se recogen estos programas de las reglas y de los descartes con el mismo nombre:
/// un estado o una copia con miles no deben provocar miles de consultas ni una lista sin fin
/// (revisión de seguridad del prompt 13). Los que no caben solo se cuentan.
pub(crate) const MAX_CANDIDATES: usize = 32;

/// Dónde se encontró un programa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Origin {
    /// Lo escribió el usuario (una ruta).
    Given,
    /// En el `PATH`.
    Path,
    /// En "App Paths" del registro.
    AppPaths,
    /// En las condiciones `ALE_APP_ID` de las reglas de WFP.
    Rules,
    /// En los descartes recientes del registro de WFP.
    RecentDrops,
    /// En el historial de bloqueos del servicio.
    History,
}

impl Origin {
    /// `true` si el origen lo controla otro: las reglas de WFP (otros programas) o los
    /// descartes recientes (cualquier programa que intente conectarse).
    pub(crate) fn is_foreign(self) -> bool {
        matches!(self, Self::Rules | Self::RecentDrops | Self::History)
    }
}

/// Un programa encontrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// Ruta NT de WFP, con las letras ASCII en minúsculas.
    pub nt_path: String,
    /// Ruta normal, para enseñarla, si se sabe.
    pub path: Option<PathBuf>,
    /// Dónde se encontró (sin repetir).
    pub origins: Vec<Origin>,
    /// En una copia, la ruta NT de este PC si la copia lo tiene en otro volumen.
    pub local_nt_path: Option<String>,
}

impl Candidate {
    /// La ruta para enseñar: la normal o, si no se sabe, la NT.
    pub(crate) fn display(&self) -> String {
        self.path
            .as_ref()
            .map_or_else(|| self.nt_path.clone(), |p| p.display().to_string())
    }
}

/// Lo que se encontró.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// Un programa; `others` son los que se llaman igual y no se eligieron.
    One {
        chosen: Candidate,
        others: Vec<Candidate>,
        /// Otros con el mismo nombre que no se recogieron ([`MAX_CANDIDATES`]).
        more: usize,
        /// Entradas del `PATH` (de antes de la elegida) y de "App Paths" de las que no se sabe si
        /// tienen el programa: Windows puede ejecutar ese.
        unchecked: Vec<String>,
    },
    /// Varios programas con ese nombre: hay que elegir con la ruta. `more`: los que no se
    /// recogieron ([`MAX_CANDIDATES`]).
    Ambiguous {
        name: String,
        candidates: Vec<Candidate>,
        more: usize,
    },
    /// Ninguno.
    NotFound {
        name: String,
        reason: NotFoundReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NotFoundReason {
    /// Se buscó el nombre en todas partes.
    Nowhere,
    /// La ruta indicada no existe en este PC (o no se puede traducir a una ruta NT).
    MissingPath,
    /// Lo escrito no es Unicode: convertido sería el nombre de otro archivo.
    NotUnicode,
}

/// `\device\…`: una ruta NT como las de WFP.
fn is_nt_path(text: &str) -> bool {
    text.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(r"\device\"))
}

/// `true` si lo escrito es una ruta y no un nombre.
fn is_path(text: &str) -> bool {
    text.contains(['\\', '/', ':'])
}

/// El nombre del archivo de una ruta NT o normal.
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// La ruta NT sin el dispositivo (`windows\system32\curl.exe`), para reconocer el mismo
/// programa en otro volumen.
fn volume_relative(nt_path: &str) -> Option<&str> {
    let rest = nt_path.get(8..).filter(|_| is_nt_path(nt_path))?;
    rest.split_once('\\').map(|(_, relative)| relative)
}

/// Las rutas NT de las condiciones `ALE_APP_ID` de las reglas, sin repetir. Las rutas de WFP se
/// pasan a minúsculas solo en ASCII: la minúscula Unicode del signo Kelvin es la `k`, y sería la
/// ruta de otro programa (auditoría de la fase 1, X-e45e7450ad). Para saber si dos son del
/// mismo programa, [`app_id_key`].
fn rule_programs(snapshot: &WfpSnapshot) -> BTreeSet<String> {
    snapshot
        .filters()
        .iter()
        .flat_map(|f| f.conditions.iter())
        .filter(|c| c.field == wk::FWPM_CONDITION_ALE_APP_ID)
        .filter_map(|c| c.value.blob_as_utf16())
        .map(|p| p.trim_end_matches('\0').to_ascii_lowercase())
        .filter(|p| is_nt_path(p))
        .collect()
}

fn add_unchecked(list: &mut Vec<String>, file: &Path) {
    let file = file.display().to_string();
    if !list.contains(&file) {
        list.push(file);
    }
}

/// Añade un candidato o, si ya está (la misma ruta NT, con [`app_id_key`]), su origen.
fn add(list: &mut Vec<Candidate>, candidate: Candidate) {
    let key = app_id_key(&candidate.nt_path);
    match list.iter_mut().find(|c| app_id_key(&c.nt_path) == key) {
        Some(existing) => {
            for origin in candidate.origins {
                if !existing.origins.contains(&origin) {
                    existing.origins.push(origin);
                }
            }
            if existing.path.is_none() {
                existing.path = candidate.path;
            }
        }
        None => list.push(candidate),
    }
}

/// Busca el programa. `copy`: el estado es una copia (las rutas de sus reglas pueden ser de
/// otro volumen que en este PC).
pub(crate) fn resolve(
    arg: &OsStr,
    sys: &dyn System,
    snapshot: &WfpSnapshot,
    events: &[NetEvent],
    copy: bool,
) -> Resolution {
    resolve_with_history(arg, sys, snapshot, events, &[], copy)
}

/// Igual, buscando además entre `history`: las rutas NT del historial del servicio.
pub(crate) fn resolve_with_history(
    arg: &OsStr,
    sys: &dyn System,
    snapshot: &WfpSnapshot,
    events: &[NetEvent],
    history: &[String],
    copy: bool,
) -> Resolution {
    let Some(text) = arg.to_str() else {
        return Resolution::NotFound {
            name: arg.to_string_lossy().into_owned(),
            reason: NotFoundReason::NotUnicode,
        };
    };
    let text = text.trim().to_owned();
    let probe = sys.probe();
    let rules = rule_programs(snapshot);

    if is_nt_path(&text) {
        let nt_path = text.to_ascii_lowercase();
        let path = probe.nt_to_dos_path(&nt_path).ok().flatten();
        return Resolution::One {
            chosen: Candidate {
                nt_path,
                path,
                origins: vec![Origin::Given],
                local_nt_path: None,
            },
            others: Vec::new(),
            more: 0,
            unchecked: Vec::new(),
        };
    }

    if is_path(&text) {
        let given = PathBuf::from(text.replace('/', "\\"));
        let absolute = if given.is_absolute() {
            given
        } else {
            match sys.current_dir() {
                Some(dir) => dir.join(given),
                None => given,
            }
        };
        let Some(nt_path) = sys.dos_to_nt_path(&absolute) else {
            return Resolution::NotFound {
                name: absolute.display().to_string(),
                reason: NotFoundReason::MissingPath,
            };
        };
        let chosen = Candidate {
            nt_path: nt_path.to_ascii_lowercase(),
            path: Some(absolute),
            origins: vec![Origin::Given],
            local_nt_path: None,
        };
        return Resolution::One {
            chosen: in_copy(chosen, &rules, copy),
            others: Vec::new(),
            more: 0,
            unchecked: Vec::new(),
        };
    }

    // Un nombre: `java` es `java.exe`.
    let name = if Path::new(&text).extension().is_some() {
        text.clone()
    } else {
        format!("{text}.exe")
    };
    let name_key = app_id_key(&name);
    let same_name = |path: &str| app_id_key(file_name(path)) == name_key;

    // 1. Lo que ejecutaría Windows: el PATH (el primero que exista) y "App Paths".
    let mut windows: Vec<Candidate> = Vec::new();
    let mut from_path = None;
    // No poder comprobarlo no es que no esté (auditoría de la fase 2, F-91dd023c64).
    let mut unchecked: Vec<String> = Vec::new();
    let mut exists = |file: &Path| match probe.file_exists(file) {
        Ok(found) => found,
        // En una unidad que no existe no hay nada.
        Err(e) if e.reason == ProbeReason::NoSuchDrive => false,
        Err(_) => {
            add_unchecked(&mut unchecked, file);
            false
        }
    };
    let mut not_unicode: Vec<PathBuf> = Vec::new();
    if let Some(path_var) = sys.env_var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            // Convertida con pérdida sería otra carpeta.
            let Some(text) = dir.to_str() else {
                not_unicode.push(dir.join(&name));
                continue;
            };
            let dir = PathBuf::from(text.trim().trim_matches('"'));
            if dir.as_os_str().is_empty() {
                continue;
            }
            let file = dir.join(&name);
            if exists(&file) {
                from_path = Some(file);
                break;
            }
        }
    }
    let app_paths: Vec<PathBuf> = sys
        .app_paths(&name)
        .into_iter()
        .filter(|p| exists(p))
        .collect();
    for file in &not_unicode {
        add_unchecked(&mut unchecked, file);
    }
    let found = from_path
        .into_iter()
        .map(|p| (p, Origin::Path))
        .chain(app_paths.into_iter().map(|p| (p, Origin::AppPaths)));
    for (file, origin) in found {
        let Some(nt_path) = sys.dos_to_nt_path(&file) else {
            continue;
        };
        let file = probe
            .nt_to_dos_path(&nt_path)
            .ok()
            .flatten()
            .unwrap_or(file);
        add(
            &mut windows,
            in_copy(
                Candidate {
                    nt_path: nt_path.to_ascii_lowercase(),
                    path: Some(file),
                    origins: vec![origin],
                    local_nt_path: None,
                },
                &rules,
                copy,
            ),
        );
    }

    // 2. Los programas de las reglas y de los descartes recientes, como mucho MAX_CANDIDATES.
    let mut seen: Vec<Candidate> = Vec::new();
    // La posición en `seen` por su clave: calcular la de cada candidato por cada regla costaría
    // el producto de lo que ocupan (revisión de la rama, prompt 14d).
    let mut seen_by_key: HashMap<String, usize> = HashMap::new();
    let mut skipped: BTreeSet<String> = BTreeSet::new();
    let recent: BTreeSet<String> = events
        .iter()
        .filter_map(|e| e.app_id.as_deref())
        .map(|p| p.trim_end_matches('\0').to_ascii_lowercase())
        .filter(|p| is_nt_path(p))
        .collect();
    let blocked: BTreeSet<String> = history
        .iter()
        .map(|p| p.trim_end_matches('\0').to_ascii_lowercase())
        .filter(|p| is_nt_path(p))
        .collect();
    let listed = rules
        .iter()
        .map(|p| (p, Origin::Rules))
        .chain(recent.iter().map(|p| (p, Origin::RecentDrops)))
        .chain(blocked.iter().map(|p| (p, Origin::History)));
    for (nt_path, origin) in listed {
        if !same_name(nt_path) {
            continue;
        }
        let key = app_id_key(nt_path);
        if let Some(existing) = seen_by_key.get(&key).and_then(|&i| seen.get_mut(i)) {
            if !existing.origins.contains(&origin) {
                existing.origins.push(origin);
            }
            continue;
        }
        if seen.len() >= MAX_CANDIDATES {
            skipped.insert(nt_path.clone());
            continue;
        }
        let path = probe.nt_to_dos_path(nt_path).ok().flatten();
        seen_by_key.insert(key, seen.len());
        seen.push(Candidate {
            nt_path: nt_path.clone(),
            path,
            origins: vec![origin],
            local_nt_path: None,
        });
    }
    let more = skipped.len();

    let (primary, rest) = if windows.is_empty() {
        (seen, Vec::new())
    } else {
        (windows, seen)
    };
    match primary.len() {
        0 => Resolution::NotFound {
            name,
            reason: NotFoundReason::Nowhere,
        },
        1 => {
            let mut all = primary;
            for candidate in rest {
                add(&mut all, candidate);
            }
            let chosen = all.remove(0);
            Resolution::One {
                chosen,
                others: all,
                more,
                unchecked,
            }
        }
        _ => {
            let mut all = primary;
            for candidate in rest {
                add(&mut all, candidate);
            }
            Resolution::Ambiguous {
                name,
                candidates: all,
                more,
            }
        }
    }
}

/// En una copia, si sus reglas tienen este mismo programa en otro volumen (la copia es de otro
/// PC, o los volúmenes cambiaron de número), se usa la ruta de la copia: es la que comparan
/// sus filtros.
fn in_copy(mut candidate: Candidate, rules: &BTreeSet<String>, copy: bool) -> Candidate {
    if !copy || rules.contains(&candidate.nt_path) {
        return candidate;
    }
    let Some(relative) = volume_relative(&candidate.nt_path) else {
        return candidate;
    };
    let mut matches = rules
        .iter()
        .filter(|r| volume_relative(r).is_some_and(|rel| rel == relative));
    if let (Some(found), None) = (matches.next(), matches.next()) {
        candidate.local_nt_path = Some(std::mem::replace(&mut candidate.nt_path, found.clone()));
    }
    candidate
}

/// El filtro de programa de `--last` y `--watch`: una ruta (NT o normal) se compara entera; un
/// nombre, con el nombre del ejecutable de cada descarte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProgramFilter {
    NtPath(String),
    Name(String),
}

impl ProgramFilter {
    /// Falla si es una ruta que no existe en este PC o si no es Unicode.
    pub(crate) fn new(arg: &OsStr, sys: &dyn System) -> Result<Self, NotFoundReason> {
        // Convertido con pérdida sería otro programa (auditoría de la fase 2, X-8b19fbe52f).
        let text = arg
            .to_str()
            .ok_or(NotFoundReason::NotUnicode)?
            .trim()
            .to_owned();
        if is_nt_path(&text) {
            return Ok(Self::NtPath(text.to_ascii_lowercase()));
        }
        if is_path(&text) {
            let given = PathBuf::from(text.replace('/', "\\"));
            let absolute = match (given.is_absolute(), sys.current_dir()) {
                (false, Some(dir)) => dir.join(given),
                _ => given,
            };
            return sys
                .dos_to_nt_path(&absolute)
                .map(|nt| Self::NtPath(nt.to_ascii_lowercase()))
                .ok_or(NotFoundReason::MissingPath);
        }
        Ok(Self::Name(if Path::new(&text).extension().is_some() {
            text
        } else {
            format!("{text}.exe")
        }))
    }

    pub(crate) fn matches(&self, event: &NetEvent) -> bool {
        event
            .app_id
            .as_deref()
            .is_some_and(|app| self.matches_path(app))
    }

    /// Igual, con la ruta NT de un programa.
    pub(crate) fn matches_path(&self, app: &str) -> bool {
        // El kernel escribe en minúsculas letras que la ruta normal o la regla dejan (la `Ñ`),
        // pero no el signo Kelvin: se compara con [`app_id_key`] (X-e45e7450ad).
        let app = app_id_key(app.trim_end_matches('\0'));
        match self {
            Self::NtPath(nt) => app == app_id_key(nt),
            Self::Name(name) => file_name(&app) == app_id_key(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::ffi::OsString;

    use rewall_model::{
        ActionType, Condition, ConditionValue, EventCollectionStatus, Filter, FilterAction, Flags,
        Guid, Key, KnownFolder, Lang, MatchType, ProbeError, ProgramIdentity, RequestedWeight,
        ServiceState, SnapshotParts, SystemProbe, UninstallEntry,
    };
    use rewall_service::setup::Failure;

    use crate::system::{EventSource, SystemError};

    /// Un PC en el que no existe nada y que cuenta las traducciones de rutas NT.
    #[derive(Default)]
    struct Counting {
        nt_calls: Cell<usize>,
    }

    impl SystemProbe for Counting {
        fn file_stamp(
            &self,
            _: &std::path::Path,
        ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
            Ok(None)
        }
        fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
            Ok(false)
        }
        fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
            self.nt_calls.set(self.nt_calls.get() + 1);
            Ok(Some(PathBuf::from(nt_path)))
        }
        fn service_state(&self, _: &str) -> Result<ServiceState, ProbeError> {
            Ok(ServiceState::Missing)
        }
        fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
            Ok(Vec::new())
        }
        fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
            Ok(None)
        }
        fn program_identity(&self, _: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
            Ok(None)
        }
    }

    #[derive(Default)]
    struct Sys {
        probe: Counting,
    }

    impl System for Sys {
        fn lang(&self) -> Lang {
            Lang::Es
        }
        fn probe(&self) -> &dyn SystemProbe {
            &self.probe
        }
        fn is_elevated(&self) -> bool {
            false
        }
        fn env_var(&self, _: &str) -> Option<OsString> {
            None
        }
        fn current_dir(&self) -> Option<PathBuf> {
            None
        }
        fn app_paths(&self, _: &str) -> Vec<PathBuf> {
            Vec::new()
        }
        fn dos_to_nt_path(&self, _: &Path) -> Option<String> {
            None
        }
        fn snapshot(&self) -> Result<WfpSnapshot, SystemError> {
            Err(SystemError::AccessDenied)
        }
        fn event_collection(&self) -> Result<EventCollectionStatus, SystemError> {
            Err(SystemError::AccessDenied)
        }
        fn net_events(&self) -> Result<Vec<NetEvent>, SystemError> {
            Ok(Vec::new())
        }
        fn subscribe(&self) -> Result<Box<dyn EventSource>, SystemError> {
            Err(SystemError::AccessDenied)
        }
        fn install_service(&self) -> Result<PathBuf, Failure> {
            unreachable!("why no instala nada")
        }
        fn uninstall_service(&self) -> Result<Option<PathBuf>, Failure> {
            unreachable!("why no quita nada")
        }
        fn watch_interrupt(&self) -> bool {
            false
        }
        fn interrupted(&self) -> bool {
            false
        }
    }

    fn app_filter(id: u64, path: &str) -> Filter {
        let mut blob: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
        blob.extend_from_slice(&[0, 0]);
        Filter {
            filter_id: id,
            key: Key::Guid(Guid::from_u128(u128::from(id))),
            name: format!("Allow {id}"),
            description: String::new(),
            flags: Flags::default(),
            provider_key: None,
            layer_key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            sublayer_key: Key::Guid(Guid::from_u128(1)),
            weight: RequestedWeight::Range(8),
            effective_weight: 0,
            action: FilterAction::new(ActionType::Permit),
            conditions: vec![Condition {
                field: Key::Guid(wk::FWPM_CONDITION_ALE_APP_ID),
                match_type: MatchType::Equal,
                value: ConditionValue::Blob(blob),
            }],
        }
    }

    /// Revisión de seguridad del prompt 13 (hallazgo 2): una copia o un estado con muchísimas
    /// rutas que se llaman igual no provoca una consulta por ruta ni una lista sin fin (W5).
    #[test]
    fn muchos_programas_con_el_mismo_nombre_tienen_tope() {
        const MANY: u64 = 500;
        let filters = (0..MANY)
            .map(|i| app_filter(i + 1, &format!(r"\device\harddiskvolume2\dir{i}\x.exe")))
            .collect();
        let snapshot = WfpSnapshot::new(SnapshotParts {
            filters,
            ..SnapshotParts::default()
        });
        let sys = Sys::default();
        match resolve(OsStr::new("x.exe"), &sys, &snapshot, &[], true) {
            Resolution::Ambiguous {
                candidates, more, ..
            } => {
                assert_eq!(candidates.len(), MAX_CANDIDATES);
                assert_eq!(more, MANY as usize - MAX_CANDIDATES);
            }
            other => panic!("debería ser ambiguo: {other:?}"),
        }
        assert!(
            sys.probe.nt_calls.get() <= MAX_CANDIDATES,
            "{} traducciones",
            sys.probe.nt_calls.get()
        );
    }

    /// Revisión de la rama (prompt 14d, W5): buscar cada ruta entre los candidatos no vuelve a
    /// recorrer las de todos ellos. Con unos candidatos de rutas muy largas y miles de reglas
    /// con el mismo nombre, el trabajo crece con lo que ocupan las rutas, no con su producto. Se
    /// mide en bytes recorridos, no en tiempo.
    #[test]
    fn regresion_muchas_rutas_con_candidatos_largos_no_disparan_el_trabajo() {
        let long = "a".repeat(8 * 1024);
        let paths: Vec<String> = (0..MAX_CANDIDATES)
            .map(|i| format!(r"\device\harddiskvolume2\{long}{i}\x.exe"))
            .chain((0..2000).map(|i| format!(r"\device\harddiskvolume2\dir{i}\x.exe")))
            .collect();
        let bytes: usize = paths.iter().map(String::len).sum();
        let snapshot = WfpSnapshot::new(SnapshotParts {
            filters: (1..).zip(&paths).map(|(i, p)| app_filter(i, p)).collect(),
            ..SnapshotParts::default()
        });
        let sys = Sys::default();
        let budget = 20 * bytes as u64;
        let (resolution, used) = rewall_model::work::with_budget(budget, || {
            resolve(OsStr::new("x.exe"), &sys, &snapshot, &[], true)
        });
        assert!(used <= budget, "{used} pasos");
        match resolution {
            Resolution::Ambiguous {
                candidates, more, ..
            } => {
                assert_eq!(candidates.len(), MAX_CANDIDATES);
                assert_eq!(more, 2000);
            }
            other => panic!("debería ser ambiguo: {other:?}"),
        }
    }

    /// Un descarte del programa `app_id`.
    fn drop_of(app_id: &str) -> NetEvent {
        NetEvent {
            time: rewall_model::UtcTime::from_unix_seconds(1_797_613_014),
            kind: rewall_model::NetEventKind::ClassifyDrop {
                filter_id: 1,
                layer_id: 48,
                direction: rewall_model::Direction::Outbound,
                is_loopback: false,
                reauth_reason: 0,
                original_profile: 0,
                current_profile: 0,
            },
            ip_protocol: Some(6),
            local_addr: None,
            remote_addr: None,
            local_port: None,
            remote_port: None,
            app_id: Some(app_id.to_owned()),
            user_sid: None,
            package_sid: None,
        }
    }

    /// La `K` de la carpeta es el signo Kelvin (U+212A): para NTFS y para el kernel, que la deja
    /// tal cual en el appId, es otra carpeta que `keepass`, aunque su minúscula Unicode sea `k`.
    const KELVIN: &str = "\\device\\harddiskvolume2\\\u{212a}eepass\\x.exe";
    const KEEPASS: &str = r"\device\harddiskvolume2\keepass\x.exe";

    /// Auditoría de la fase 1, X-e45e7450ad: las rutas de las reglas y de los descartes se
    /// pasaban a minúsculas Unicode, y el programa de una regla con el signo Kelvin se tomaba
    /// por el de `keepass`.
    #[test]
    fn regresion_el_programa_de_una_regla_no_se_confunde_con_otro_por_el_signo_kelvin() {
        let snapshot = WfpSnapshot::new(SnapshotParts {
            filters: vec![app_filter(1, KELVIN)],
            ..SnapshotParts::default()
        });
        let sys = Sys::default();
        for events in [Vec::new(), vec![drop_of(KELVIN)]] {
            match resolve(OsStr::new("x.exe"), &sys, &snapshot, &events, false) {
                Resolution::One { chosen, others, .. } => {
                    assert_eq!(chosen.nt_path, KELVIN);
                    assert!(others.is_empty(), "{others:?}");
                }
                other => panic!("debería ser uno: {other:?}"),
            }
        }
    }

    #[test]
    fn regresion_el_filtro_de_programa_no_confunde_el_signo_kelvin_con_la_k() {
        let sys = Sys::default();
        let filter = ProgramFilter::new(OsStr::new(KELVIN), &sys).expect("ruta NT");
        assert!(filter.matches(&drop_of(KELVIN)));
        assert!(!filter.matches(&drop_of(KEEPASS)));
        let filter = ProgramFilter::new(OsStr::new(KEEPASS), &sys).expect("ruta NT");
        assert!(!filter.matches(&drop_of(KELVIN)));
    }

    /// El mismo programa con la `Ñ` de su regla (como la deja `FwpmGetAppIdFromFileName0`) y
    /// la `ñ` de su descarte (como la escribe el kernel): para NTFS es la misma carpeta.
    #[test]
    fn la_n_de_una_regla_y_la_de_un_descarte_son_el_mismo_programa() {
        let rule = r"\device\harddiskvolume2\carpeta Ñandú\x.exe";
        let kernel = r"\device\harddiskvolume2\carpeta ñandú\x.exe";
        let snapshot = WfpSnapshot::new(SnapshotParts {
            filters: vec![app_filter(1, rule)],
            ..SnapshotParts::default()
        });
        let sys = Sys::default();
        match resolve(
            OsStr::new("x.exe"),
            &sys,
            &snapshot,
            &[drop_of(kernel)],
            false,
        ) {
            Resolution::One { chosen, others, .. } => {
                assert_eq!(chosen.origins, [Origin::Rules, Origin::RecentDrops]);
                assert!(others.is_empty(), "{others:?}");
            }
            other => panic!("debería ser uno: {other:?}"),
        }
        // Y el filtro de `--watch` con la ruta de la regla casa con el descarte, igual que un
        // nombre escrito con la `Ñ`.
        let filter = ProgramFilter::new(OsStr::new(rule), &sys).expect("ruta NT");
        assert!(filter.matches(&drop_of(kernel)));
        let filter = ProgramFilter::new(OsStr::new("Ñandú"), &sys).expect("nombre");
        assert!(filter.matches(&drop_of(r"\device\harddiskvolume2\carpeta\ñandú.exe")));
    }

    #[test]
    fn rutas_nombres_y_volumenes() {
        assert!(is_nt_path(r"\Device\HarddiskVolume2\x.exe"));
        assert!(!is_nt_path(r"C:\x.exe"));
        assert!(!is_nt_path("\\dev"));
        assert!(is_path(r"C:\x.exe") && is_path("bin/x.exe") && is_path(r".\x.exe"));
        assert!(!is_path("java") && !is_path("curl.exe"));
        assert_eq!(
            file_name(r"\device\harddiskvolume2\a\b\curl.exe"),
            "curl.exe"
        );
        assert_eq!(file_name("curl.exe"), "curl.exe");
        assert_eq!(
            volume_relative(r"\device\harddiskvolume2\windows\system32\curl.exe"),
            Some(r"windows\system32\curl.exe")
        );
        assert_eq!(volume_relative(r"C:\x.exe"), None);
        assert_eq!(volume_relative(r"\device\solo"), None);
    }
}
