//! Las carpetas donde un programa sin administrador no puede poner nada: Archivos de programa y, de
//! `System32` y `SysWOW64`, sus archivos (debajo de ellas hay carpetas en las que cualquiera escribe).
//!
//! Sirven para que nadie esconda el bloqueo de otro programa inventando miles: los instalados pasan primero,
//! al explicar (`watch/waiting.rs`) y al nombrarlos en un aviso ([`crate::alerts`]).

use std::path::PathBuf;

use rewall_diag::app_id_key;
use rewall_model::{KnownFolder, SystemProbe as _};
use rewall_sys::LiveProbe;

/// Por las claves de sus rutas NT ([`app_id_key`]), acabadas en `\`.
#[derive(Debug, Clone, Default)]
pub struct Protected {
    /// Con todo lo que cuelga.
    trees: Vec<String>,
    /// Solo sus archivos.
    folders: Vec<String>,
}

impl Protected {
    /// Con rutas NT acabadas en `\`.
    pub fn new<'a>(
        trees: impl IntoIterator<Item = &'a str>,
        folders: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        Self {
            trees: trees.into_iter().map(app_id_key).collect(),
            folders: folders.into_iter().map(app_id_key).collect(),
        }
    }

    /// Las de este PC. La que no se puede resolver se queda fuera.
    pub fn of_this_pc() -> Self {
        let nt = |path: PathBuf| {
            let nt = LiveProbe.dos_to_nt_path(&path).ok()?;
            Some(format!("{nt}\\"))
        };
        let trees: Vec<String> = [KnownFolder::ProgramFiles, KnownFolder::ProgramFilesX86]
            .into_iter()
            .filter_map(|folder| LiveProbe.known_folder(folder).ok().flatten())
            .filter_map(nt)
            .collect();
        let windows = std::env::var_os("SystemRoot").map(PathBuf::from);
        let folders: Vec<String> = windows
            .iter()
            .flat_map(|root| [root.join("System32"), root.join("SysWOW64")])
            .filter_map(nt)
            .collect();
        Self::new(
            trees.iter().map(String::as_str),
            folders.iter().map(String::as_str),
        )
    }

    /// Si el programa de esa ruta NT está en una de ellas.
    pub fn contains(&self, app_id: &str) -> bool {
        if self.trees.is_empty() && self.folders.is_empty() {
            return false;
        }
        let key = app_id_key(app_id);
        let file_in = |folder: &String| {
            let name = key.strip_prefix(folder.as_str());
            // Con `:` es un flujo de algo que hay dentro, y en una carpeta de las que cualquiera escribe (F-8652ff186a).
            name.is_some_and(|name| !name.contains(['\\', ':']))
        };
        self.trees.iter().any(|tree| key.starts_with(tree.as_str()))
            || self.folders.iter().any(file_in)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn las_de_este_pc() {
        let protected = Protected::of_this_pc();
        let var = |name: &str| PathBuf::from(std::env::var_os(name).expect(name));
        let nt = |path: PathBuf| LiveProbe.dos_to_nt_path(&path).expect("existe");
        let system32 = var("SystemRoot").join("System32");
        assert!(protected.contains(&nt(system32.join("curl.exe"))));
        let program_files = nt(var("ProgramFiles"));
        assert!(protected.contains(&format!("{program_files}\\x\\x.exe")));

        // Donde cualquiera escribe.
        let windows = nt(var("SystemRoot"));
        for path in [
            format!("{windows}\\temp\\x.exe"),
            format!("{windows}\\system32\\spool\\drivers\\color\\x.exe"),
            format!("{program_files}-de-otro\\x.exe"),
            // F-8652ff186a: un flujo de una carpeta en la que cualquiera escribe no es un archivo de System32.
            format!("{windows}\\system32\\tasks:x.exe"),
            format!("{}\\x.exe", nt(var("TEMP"))),
        ] {
            assert!(!protected.contains(&path), "{path}");
        }
    }
}
