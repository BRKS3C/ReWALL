//! Identidad de un ejecutable (R03): su recurso de versión (`version.rs`) y su firma digital
//! (`signature.rs`). Solo en unidades locales ([`LocalPath`]): con una ruta de red se responde
//! que no se sabe, sin abrirla.

use std::path::Path;

use rewall_model::{ProbeError, ProgramIdentity};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;

use crate::files::LocalPath;
use crate::{short, signature, version, win32_message};

/// La identidad del ejecutable de esta ruta. `Ok(None)` si no existe.
pub(crate) fn program_identity(path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
    let what = format!("la identidad de {}", short(&path.to_string_lossy()));
    let local = LocalPath::new(path, &what)?;
    let fail = |reason: String| ProbeError {
        what: what.clone(),
        reason,
    };
    match local.attributes() {
        Ok(None) => return Ok(None),
        Ok(Some(attributes)) if attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 => {
            return Err(fail("es una carpeta, no un programa".into()));
        }
        Ok(Some(_)) => {}
        Err(code) => return Err(fail(win32_message(code))),
    }
    Ok(Some(ProgramIdentity {
        version: version::version_info(&local),
        signature: signature::signature(&local),
    }))
}
