//! `LiveProbe`: el [`SystemProbe`] real, que pregunta a Windows en el momento.

use std::path::{Path, PathBuf};

use rewall_model::{KnownFolder, ProbeError, ServiceState, SystemProbe, UninstallEntry};

use crate::{files, registry, services};

/// El [`SystemProbe`] real. No guarda nada: cada pregunta consulta el sistema en ese momento.
/// Ninguna necesita administrador y ninguna toca la red.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveProbe;

impl SystemProbe for LiveProbe {
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        files::file_exists(path)
    }

    /// Todavía no: las rutas NT se portan en el prompt 10 (`paths.rs` del prototipo). Mientras,
    /// responde que no lo sabe, y el diagnóstico lo dice.
    fn nt_to_dos_path(&self, _nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        Err(ProbeError {
            what: "la ruta normal de una ruta NT".into(),
            reason: "LiveProbe todavía no traduce rutas NT (llega en el prompt 10)".into(),
        })
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        services::service_state(name)
    }

    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        registry::uninstall_entries()
    }

    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        registry::program_files(folder)
    }
}
