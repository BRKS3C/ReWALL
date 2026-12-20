//! Identidad de un ejecutable (R03): su recurso de versión (`version.rs`) y su firma digital
//! (`signature.rs`). Solo en unidades locales ([`LocalPath`]): con una ruta de red se responde
//! que no se sabe, sin abrirla. El archivo se abre una vez, sin seguir enlaces
//! ([`LocalPath::open_no_follow`]), y todo se lee de ese handle.

use std::path::Path;

use rewall_model::{ProbeError, ProgramIdentity};
use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

use crate::files::{LocalPath, OpenError, Pin, Want, probe_error};
use crate::{short, signature, version};

/// La identidad del ejecutable de esta ruta. `Ok(None)` si no existe; `ProbeError` si es una
/// carpeta o si la ruta pasa por un enlace, entre otros.
pub(crate) fn program_identity(path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
    let what = format!("la identidad de {}", short(&path.to_string_lossy()));
    let local = LocalPath::new(path, &what)?;
    let opened = match local.open_no_follow(FILE_GENERIC_READ, Want::File, Pin::Share) {
        Ok(opened) => opened,
        Err(OpenError::NotFound) => return Ok(None),
        Err(error) => return Err(probe_error(what, error)),
    };
    // La firma primero: vuelve al principio del archivo antes de leerlo, y la versión lee cada
    // parte por su posición.
    let signature = signature::signature(local.as_pcwstr(), opened.file());
    let version = version::version_info(&opened, local.file_name().as_deref());
    Ok(Some(ProgramIdentity { version, signature }))
}
