//! `LiveProbe`: el [`SystemProbe`] real, que pregunta a Windows en el momento.

use std::path::{Path, PathBuf};

use rewall_model::{
    FileStamp, KnownFolder, ProbeError, ProgramIdentity, ServiceState, SystemProbe, UninstallEntry,
};

use crate::{appid, files, identity, paths, registry, services};

/// El [`SystemProbe`] real. No guarda nada: cada pregunta consulta el sistema en ese momento.
/// Ninguna necesita administrador y ninguna toca la red.
#[derive(Debug, Clone, Copy, Default)]
pub struct LiveProbe;

impl LiveProbe {
    /// Ruta NT de WFP (`\device\harddiskvolume2\…`, con las letras ASCII en minúsculas) de un
    /// archivo que existe en una unidad local: la que usa la condición
    /// `FWPM_CONDITION_ALE_APP_ID` de un filtro, la misma que da `FwpmGetAppIdFromFileName0`.
    /// Sale del archivo abierto sin seguir enlaces (`appid.rs`). No necesita administrador. Con
    /// una ruta que no es de una unidad local o que pasa por un enlace, `ProbeError`.
    pub fn dos_to_nt_path(&self, path: &Path) -> Result<String, ProbeError> {
        appid::dos_to_nt_path(path)
    }

    /// Las rutas que registra "App Paths" para un ejecutable (`chrome.exe`), del usuario y de
    /// la máquina: lo que abre `Win+R` con ese nombre aunque no esté en el `PATH`. No comprueba
    /// que existan. Vacío si el nombre lleva carpetas o no hay nada. No necesita administrador.
    pub fn app_paths(&self, exe_name: &str) -> Vec<PathBuf> {
        registry::app_paths(exe_name)
    }
}

impl SystemProbe for LiveProbe {
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        files::file_exists(path)
    }

    /// Por las letras de unidad del sistema (`paths.rs`) y, si es de una unidad local y existe,
    /// con sus mayúsculas reales (`files::real_case`). Una ruta de red se queda como texto.
    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        let dos = paths::nt_to_dos_path(nt_path)?;
        Ok(dos.map(|path| files::real_case(&path).unwrap_or(path)))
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

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        identity::program_identity(path)
    }

    fn file_stamp(&self, path: &Path) -> Result<Option<FileStamp>, ProbeError> {
        files::file_stamp(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::tests::TempTree;

    #[test]
    fn ida_y_vuelta_normal_nt_normal_con_las_mayusculas_reales() {
        let tree = TempTree::new("ida-y-vuelta");
        let nt = LiveProbe
            .dos_to_nt_path(&tree.file)
            .expect("se abre sin administrador ni enlaces");
        // WFP la da como ruta de dispositivo, con las letras ASCII en minúsculas: las demás
        // (`Ñ`) se quedan como están (comprobado en Windows 11, 2026-12-19).
        assert!(nt.starts_with(r"\device\"), "{nt}");
        assert_eq!(nt, nt.to_ascii_lowercase());
        assert!(nt.ends_with(r"\carpeta Ñandú\programa.exe"), "{nt}");
        let back = LiveProbe
            .nt_to_dos_path(&nt)
            .expect("se leen las unidades")
            .expect("la carpeta temporal tiene letra de unidad");
        assert_eq!(back, files::real_case(&tree.file).expect("existe"));
        assert!(
            back.to_string_lossy()
                .ends_with(r"\Carpeta Ñandú\Programa.EXE")
        );
    }

    #[test]
    fn la_ruta_nt_de_un_archivo_que_no_existe_no_se_inventa() {
        let tree = TempTree::new("nt-no-existe");
        let missing = tree.file.with_file_name("no-existe.exe");
        assert!(LiveProbe.dos_to_nt_path(&missing).is_err());
    }

    #[test]
    fn una_ruta_nt_que_no_existe_sale_como_la_da_wfp() {
        let tree = TempTree::new("nt-minusculas");
        let nt = LiveProbe.dos_to_nt_path(&tree.file).expect("existe");
        let missing = nt.replace("programa.exe", "no-existe.exe");
        let dos = LiveProbe
            .nt_to_dos_path(&missing)
            .expect("se leen las unidades")
            .expect("tiene letra");
        // Sin el archivo no hay mayúsculas reales que poner: se queda en minúsculas.
        assert!(
            dos.to_string_lossy()
                .ends_with(r"\carpeta Ñandú\no-existe.exe"),
            "{}",
            dos.display()
        );
    }
}
