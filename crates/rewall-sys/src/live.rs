//! `LiveProbe`: el [`SystemProbe`] real, que pregunta a Windows en el momento.

use std::path::{Path, PathBuf};

use rewall_model::{KnownFolder, ProbeError, ServiceState, SystemProbe, UninstallEntry};

use crate::{files, paths, registry, services};

/// El [`SystemProbe`] real. No guarda nada: cada pregunta consulta el sistema en ese momento.
/// Ninguna necesita administrador y ninguna toca la red.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveProbe;

impl SystemProbe for LiveProbe {
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        files::file_exists(path)
    }

    /// Por las letras de unidad del sistema (`paths.rs`). La ruta sale en minúsculas, como la da
    /// WFP: sus mayúsculas reales llegan en el prompt 10.
    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        paths::nt_to_dos_path(nt_path)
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
