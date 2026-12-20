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

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use rewall_model::{NetEvent, WfpSnapshot, wellknown as wk};

use crate::system::System;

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
}

impl Origin {
    /// "del PATH", "de las reglas de WFP"…
    pub(crate) fn source_text(self) -> &'static str {
        match self {
            Self::Given => "de la ruta indicada",
            Self::Path => "del PATH",
            Self::AppPaths => "de App Paths",
            Self::Rules => "de las reglas de WFP",
            Self::RecentDrops => "de los descartes recientes",
        }
    }

    /// "en el PATH", "en las reglas de WFP"…
    pub(crate) fn in_text(self) -> &'static str {
        match self {
            Self::Given => "en la ruta indicada",
            Self::Path => "en el PATH",
            Self::AppPaths => "en App Paths",
            Self::Rules => "en las reglas de WFP",
            Self::RecentDrops => "en los descartes recientes",
        }
    }
}

/// Un programa encontrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// Ruta NT de WFP, en minúsculas.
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
    },
    /// Varios programas con ese nombre: hay que elegir con la ruta.
    Ambiguous {
        name: String,
        candidates: Vec<Candidate>,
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

/// Las rutas NT de las condiciones `ALE_APP_ID` de las reglas, sin repetir.
fn rule_programs(snapshot: &WfpSnapshot) -> BTreeSet<String> {
    snapshot
        .filters()
        .iter()
        .flat_map(|f| f.conditions.iter())
        .filter(|c| c.field == wk::FWPM_CONDITION_ALE_APP_ID)
        .filter_map(|c| c.value.blob_as_utf16())
        .map(|p| p.trim_end_matches('\0').to_lowercase())
        .filter(|p| is_nt_path(p))
        .collect()
}

/// Añade un candidato o, si ya está (misma ruta NT), su origen.
fn add(list: &mut Vec<Candidate>, candidate: Candidate) {
    match list.iter_mut().find(|c| c.nt_path == candidate.nt_path) {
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
    let text = arg.to_string_lossy().trim().to_owned();
    let probe = sys.probe();
    let rules = rule_programs(snapshot);

    if is_nt_path(&text) {
        let nt_path = text.to_lowercase();
        let path = probe.nt_to_dos_path(&nt_path).ok().flatten();
        return Resolution::One {
            chosen: Candidate {
                nt_path,
                path,
                origins: vec![Origin::Given],
                local_nt_path: None,
            },
            others: Vec::new(),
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
            nt_path: nt_path.to_lowercase(),
            path: Some(absolute),
            origins: vec![Origin::Given],
            local_nt_path: None,
        };
        return Resolution::One {
            chosen: in_copy(chosen, &rules, copy),
            others: Vec::new(),
        };
    }

    // Un nombre: `java` es `java.exe`.
    let name = if Path::new(&text).extension().is_some() {
        text.clone()
    } else {
        format!("{text}.exe")
    };
    let same_name = |path: &str| file_name(path).eq_ignore_ascii_case(&name);

    // 1. Lo que ejecutaría Windows: el PATH (el primero que exista) y "App Paths".
    let mut windows: Vec<Candidate> = Vec::new();
    let mut from_path = None;
    if let Some(path_var) = sys.env_var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let dir = PathBuf::from(dir.to_string_lossy().trim().trim_matches('"'));
            if dir.as_os_str().is_empty() {
                continue;
            }
            let file = dir.join(&name);
            if probe.file_exists(&file).unwrap_or(false) {
                from_path = Some(file);
                break;
            }
        }
    }
    let app_paths = sys
        .app_paths(&name)
        .into_iter()
        .filter(|p| probe.file_exists(p).unwrap_or(false));
    let found = from_path
        .into_iter()
        .map(|p| (p, Origin::Path))
        .chain(app_paths.map(|p| (p, Origin::AppPaths)));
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
                    nt_path: nt_path.to_lowercase(),
                    path: Some(file),
                    origins: vec![origin],
                    local_nt_path: None,
                },
                &rules,
                copy,
            ),
        );
    }

    // 2. Los programas de las reglas y de los descartes recientes.
    let mut seen: Vec<Candidate> = Vec::new();
    let recent = events
        .iter()
        .filter_map(|e| e.app_id.as_deref())
        .map(|p| p.trim_end_matches('\0').to_lowercase())
        .filter(|p| is_nt_path(p));
    let listed = rules
        .iter()
        .cloned()
        .map(|p| (p, Origin::Rules))
        .chain(recent.map(|p| (p, Origin::RecentDrops)));
    for (nt_path, origin) in listed {
        if !same_name(&nt_path) {
            continue;
        }
        let path = probe.nt_to_dos_path(&nt_path).ok().flatten();
        add(
            &mut seen,
            Candidate {
                nt_path,
                path,
                origins: vec![origin],
                local_nt_path: None,
            },
        );
    }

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
    /// `None` si es una ruta que no existe en este PC.
    pub(crate) fn new(arg: &OsStr, sys: &dyn System) -> Option<Self> {
        let text = arg.to_string_lossy().trim().to_owned();
        if is_nt_path(&text) {
            return Some(Self::NtPath(text.to_lowercase()));
        }
        if is_path(&text) {
            let given = PathBuf::from(text.replace('/', "\\"));
            let absolute = match (given.is_absolute(), sys.current_dir()) {
                (false, Some(dir)) => dir.join(given),
                _ => given,
            };
            return sys
                .dos_to_nt_path(&absolute)
                .map(|nt| Self::NtPath(nt.to_lowercase()));
        }
        Some(Self::Name(if Path::new(&text).extension().is_some() {
            text
        } else {
            format!("{text}.exe")
        }))
    }

    pub(crate) fn matches(&self, event: &NetEvent) -> bool {
        let Some(app) = event.app_id.as_deref() else {
            return false;
        };
        let app = app.trim_end_matches('\0');
        match self {
            Self::NtPath(nt) => app.eq_ignore_ascii_case(nt),
            Self::Name(name) => file_name(app).eq_ignore_ascii_case(name),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
