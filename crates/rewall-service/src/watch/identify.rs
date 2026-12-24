//! Quién es el programa de un grupo: su archivo, leído y comprobado. Solo vale si es el que había cuando se
//! descartó: en la misma ruta se puede poner otro antes de que le toque explicarse (F-b8df06e5cd).

use std::path::{Path, PathBuf};
use std::time::Duration;

use rewall_diag::{changed_file, identity_since};
use rewall_model::{
    FileStamp, KnownFolder, ProbeError, ProgramIdentity, ServiceState, SystemProbe, UninstallEntry,
    UtcTime,
};

/// Con qué archivo estaba una ruta al mirarla: `None` si no se pudo saber; `Some(None)` si no había ninguno.
pub type Seen = Option<Option<FileStamp>>;

/// El programa del que se quiere saber quién es.
#[derive(Debug, Clone)]
pub struct Request {
    /// Su ruta NT, el `appId` de sus descartes.
    pub nt_path: String,
    /// La hora de su primer descarte.
    pub since: UtcTime,
    /// Con qué archivo estaba la ruta al recibirlo.
    pub seen: Seen,
}

/// Lo que se ha leído de él.
#[derive(Debug, Clone)]
pub struct Identified {
    nt_path: String,
    /// Su ruta normal. `None` si no tiene o no se pudo traducir.
    path: Option<PathBuf>,
    identity: Result<Option<ProgramIdentity>, ProbeError>,
    /// Lo que se ha tardado, que cuenta en el tope de trabajo.
    pub took: Duration,
}

/// Quien lee las identidades aparte, para que el que vigila siga recibiendo mientras: un programa puede ser de
/// cientos de MiB, y hay que resumirlo entero (F-ba7b69b7d6).
pub trait Identifier {
    /// Empieza con una. Hasta que [`Self::finished`] la da, no se pide otra.
    fn start(&mut self, request: Request);
    /// La que se pidió, esperando como mucho `limit`. `None` si aún no está.
    fn finished(&mut self, limit: Duration) -> Option<Identified>;
}

pub fn identify(probe: &dyn SystemProbe, request: &Request) -> Identified {
    let path = probe.nt_to_dos_path(&request.nt_path).ok().flatten();
    let identity = match &path {
        Some(path) => read(probe, path, request),
        None => Ok(None),
    };
    Identified {
        nt_path: request.nt_path.clone(),
        path,
        identity,
        took: Duration::ZERO,
    }
}

fn read(
    probe: &dyn SystemProbe,
    path: &Path,
    request: &Request,
) -> Result<Option<ProgramIdentity>, ProbeError> {
    let identity = identity_since(probe, path, Some(request.since))?;
    // Y el mismo que al recibir el descarte: las horas de un archivo las puede cambiar su dueño.
    // Si entonces no había ninguno, el de ahora tampoco es.
    if let Some(seen) = request.seen
        && identity.is_some()
        && probe.file_stamp(path)? != seen
    {
        return Err(changed_file(path));
    }
    Ok(identity)
}

/// La sonda con la que se explica el grupo: de su programa responde lo que ya se leyó y comprobó.
pub(super) struct Prepared<'a> {
    pub(super) inner: &'a dyn SystemProbe,
    pub(super) done: &'a Identified,
}

impl Prepared<'_> {
    fn is_its(&self, path: &Path) -> bool {
        self.done.path.as_deref() == Some(path)
    }
}

impl SystemProbe for Prepared<'_> {
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        self.inner.file_exists(path)
    }

    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        // También si no la tiene: si no, el archivo se leería aquí, sin comprobar.
        if nt_path == self.done.nt_path {
            return Ok(self.done.path.clone());
        }
        self.inner.nt_to_dos_path(nt_path)
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        self.inner.service_state(name)
    }

    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        self.inner.uninstall_entries()
    }

    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        self.inner.known_folder(folder)
    }

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        if self.is_its(path) {
            return self.done.identity.clone();
        }
        self.inner.program_identity(path)
    }

    fn file_stamp(&self, path: &Path) -> Result<Option<FileStamp>, ProbeError> {
        // Ya comprobado al leerlo.
        if self.is_its(path) {
            return Ok(None);
        }
        self.inner.file_stamp(path)
    }
}

#[cfg(test)]
mod tests {
    use rewall_sys::LiveProbe;

    use super::*;

    /// De verdad: de un programa que está ahí desde antes del descarte, y no ha cambiado, se sabe quién es.
    #[test]
    fn de_un_ejecutable_que_no_ha_cambiado_se_sabe_quien_es() {
        let exe = std::env::current_exe().expect("se sabe");
        let request = Request {
            nt_path: LiveProbe.dos_to_nt_path(&exe).expect("tiene ruta NT"),
            since: UtcTime::from_system_time(std::time::SystemTime::now()),
            seen: LiveProbe.file_stamp(&exe).ok(),
        };
        let done = identify(&LiveProbe, &request);
        assert!(matches!(done.identity, Ok(Some(_))), "{:?}", done.identity);
    }
}
