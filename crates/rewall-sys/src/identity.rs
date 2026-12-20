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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// Una carpeta temporal con `Programa.EXE` (una copia de `cmd.exe`) y, si se pide, su
    /// traducción `<idioma>\Programa.EXE.mui`. Se borra al soltarla.
    struct MuiTree {
        root: PathBuf,
        program: PathBuf,
    }

    impl MuiTree {
        fn new(tag: &str, mui: Option<Vec<u8>>) -> Self {
            let root =
                std::env::temp_dir().join(format!("ReWALL-mui-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("se crea la carpeta temporal");
            let program = root.join("Programa.EXE");
            std::fs::copy(system32("cmd.exe"), &program).expect("se copia cmd.exe");
            if let Some(bytes) = mui {
                let folder = root.join(language());
                std::fs::create_dir_all(&folder).expect("se crea la carpeta del idioma");
                std::fs::write(folder.join("Programa.EXE.mui"), bytes).expect("se escribe el .mui");
            }
            Self { root, program }
        }

        fn description(&self) -> Option<String> {
            program_identity(&self.program)
                .expect("se lee la identidad")
                .expect("existe")
                .version
                .and_then(|v| v.description)
        }
    }

    impl Drop for MuiTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn system32(name: &str) -> PathBuf {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        PathBuf::from(windows).join("System32").join(name)
    }

    /// El idioma de la interfaz (`es-ES`), como lo busca `version.rs`.
    fn language() -> String {
        crate::version::tests::ui_language_name().expect("Windows tiene idioma de interfaz")
    }

    /// El `.mui` de un programa de Windows en el idioma de la interfaz.
    fn windows_mui(program: &str) -> Vec<u8> {
        let path = system32(&format!(r"{}\{program}.mui", language()));
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// La descripción de `cmd.exe` sin traducir, la de su propio recurso de versión.
    const OWN: &str = "Windows Command Processor";

    #[test]
    fn sin_mui_salen_los_textos_del_propio_programa() {
        assert_eq!(
            MuiTree::new("sin", None).description().as_deref(),
            Some(OWN)
        );
    }

    #[test]
    fn el_mui_de_otro_programa_no_se_usa() {
        // Firmado por Microsoft, pero es el de where.exe: su suma no es la de cmd.exe.
        let tree = MuiTree::new("otro", Some(windows_mui("where.exe")));
        assert_eq!(tree.description().as_deref(), Some(OWN));
    }

    #[test]
    fn un_mui_cambiado_no_se_usa() {
        // El de cmd.exe con un byte cambiado en sus textos: su suma sigue siendo la de cmd.exe,
        // pero ya no tiene firma.
        let mut bytes = windows_mui("cmd.exe");
        let len = bytes.len();
        bytes[len / 2] ^= 0x20;
        let tree = MuiTree::new("cambiado", Some(bytes));
        assert_eq!(tree.description().as_deref(), Some(OWN));
    }

    #[test]
    fn el_mui_del_programa_con_su_firma_se_usa() {
        let tree = MuiTree::new("bueno", Some(windows_mui("cmd.exe")));
        let expected = program_identity(&system32("cmd.exe"))
            .unwrap()
            .unwrap()
            .version
            .and_then(|v| v.description);
        assert_eq!(tree.description(), expected);
    }
}
