//! Identidad de un ejecutable (R03): su recurso de versión (`version.rs`) y su firma digital
//! (`signature.rs`). Solo en unidades locales ([`LocalPath`]): con una ruta de red se responde
//! que no se sabe, sin abrirla. El archivo se abre una vez, sin seguir enlaces
//! ([`LocalPath::open_no_follow`]), y todo se lee de ese handle.
//!
//! Los textos traducidos (`<idioma>\<archivo>.mui`) solo se usan si el `.mui` es del programa:
//! los dos con firma válida del mismo firmante y la misma suma MUI ([`trusted_translation`]).
//! Si no, alguien que pueda crear una carpeta junto a un programa firmado le pondría otro nombre
//! y otro editor. "El mismo firmante" es el mismo nombre completo (DN) del certificado que firma
//! y la misma raíz ([`SignerId`]), no solo el mismo nombre simple (hallazgo F-f76bfb6207).

use std::path::Path;

use rewall_model::{ProbeError, ProbeSubject, ProgramIdentity, Signature};
#[cfg(doc)]
use signature::SignerId;
use signature::Verified;
use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows::core::PCWSTR;

use crate::files::{LocalPath, OpenError, OpenedPath, Want, probe_error};
use crate::{short, signature, version};

/// La identidad del ejecutable de esta ruta. `Ok(None)` si no existe; `ProbeError` si es una
/// carpeta o si la ruta pasa por un enlace, entre otros.
pub(crate) fn program_identity(path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
    let what = ProbeSubject::Identity {
        path: short(&path.to_string_lossy()),
    };
    let local = LocalPath::new(path, &what)?;
    let opened = match local.open_no_follow(FILE_GENERIC_READ, Want::File) {
        Ok(opened) => opened,
        Err(OpenError::NotFound) => return Ok(None),
        Err(error) => return Err(probe_error(what, error)),
    };
    // La firma primero: vuelve al principio del archivo antes de leerlo, y la versión lee cada
    // parte por su posición.
    let verified = signature::verify_file(local.as_pcwstr(), opened.file());
    let translation = trusted_translation(&local, &opened, &verified);
    let version = version::version_info(&opened, translation.as_ref());
    Ok(Some(ProgramIdentity {
        version,
        signature: verified.signature,
    }))
}

/// El `.mui` del programa, si es suyo: el programa tiene una firma válida, el `.mui` también y
/// del mismo firmante ([`SignerId`]: el mismo DN y la misma raíz), y los dos tienen la misma
/// suma MUI.
fn trusted_translation(
    local: &LocalPath,
    opened: &OpenedPath,
    own: &Verified,
) -> Option<OpenedPath> {
    let (Signature::Valid { .. }, Some(signer)) = (&own.signature, &own.signer) else {
        return None;
    };
    let file_name = local.file_name()?;
    let (mui, language) = version::open_translation(opened, &file_name)?;
    let mut mui_name = file_name;
    mui_name.extend(".mui".encode_utf16());
    let name = local.sibling(&[&language, &mui_name]);
    let theirs = signature::verify_file(PCWSTR(name.as_ptr()), mui.file());
    let same_signer = matches!(theirs.signature, Signature::Valid { .. })
        && theirs.signer.as_ref() == Some(signer);
    (same_signer && version::same_mui_checksum(opened, &mui)).then_some(mui)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::test_support::{Oplock, query_with_oplock};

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

    // --- Oplocks (hallazgos F-97d430c466 y F-a32c9b1cf1) ----------------------------------
    //
    // El dueño de un archivo puede ponerle un oplock y no confirmar nunca su ruptura. Quien lo
    // abra para leerlo sin `FILE_COMPLETE_IF_OPLOCKED` se queda esperando: `rewall why`, `--watch`
    // y, en la fase 2, el servicio. La consulta corre en otro hilo con tiempo límite.

    #[test]
    fn un_oplock_sobre_el_programa_no_cuelga_la_identidad() {
        let tree = MuiTree::new("oplock", None);
        let oplock = Oplock::read_write_handle(&tree.program).expect("se concede el oplock");
        let program = tree.program.clone();
        let error = query_with_oplock(oplock, move || program_identity(&program))
            .expect_err("con el oplock de otro, no se sabe");
        assert!(error.reason.to_string().contains("oplock"), "{error}");
    }

    #[test]
    fn un_oplock_sobre_el_mui_no_cuelga_la_identidad() {
        let tree = MuiTree::new("oplock-mui", Some(windows_mui("cmd.exe")));
        let mui = tree.root.join(language()).join("Programa.EXE.mui");
        let oplock = Oplock::read_write_handle(&mui).expect("se concede el oplock");
        let program = tree.program.clone();
        let identity = query_with_oplock(oplock, move || program_identity(&program))
            .expect("el programa se lee")
            .expect("existe");
        // El `.mui` no se usa: salen los textos del propio programa.
        assert_eq!(
            identity.version.and_then(|v| v.description).as_deref(),
            Some(OWN)
        );
    }

    // --- Archivos que otro está escribiendo (hallazgos F-a3836e2f6b y F-c99d4aa839) ---------
    //
    // La firma y la versión se leen una detrás de otra del mismo handle. Si otro pudiera
    // escribir el archivo entre medias, saldría la firma de un contenido junto a los textos de
    // otro: una identidad que no existe en ningún archivo.

    /// Un handle de escritura sobre el archivo, como el de quien lo está cambiando. La biblioteca
    /// estándar lo abre compartido del todo.
    fn writer(path: &Path) -> std::fs::File {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("se abre para escribir")
    }

    #[test]
    fn un_programa_que_otro_esta_escribiendo_no_tiene_identidad() {
        let tree = MuiTree::new("escritor", None);
        let _writer = writer(&tree.program);
        let error = program_identity(&tree.program)
            .expect_err("puede cambiar entre la firma y la versión: no se sabe");
        assert!(error.reason.to_string().contains("escribir"), "{error}");
    }

    #[test]
    fn un_mui_que_otro_esta_escribiendo_no_se_usa() {
        let tree = MuiTree::new("escritor-mui", Some(windows_mui("cmd.exe")));
        let local = LocalPath::new(&tree.program, &ProbeSubject::AnyExists).expect("ruta local");
        let opened = local
            .open_no_follow(FILE_GENERIC_READ, Want::File)
            .expect("se abre el programa");
        let name = local.file_name().expect("tiene nombre");
        assert!(
            version::open_translation(&opened, &name).is_some(),
            "sin nadie que lo escriba, el .mui se abre"
        );
        let _writer = writer(&tree.root.join(language()).join("Programa.EXE.mui"));
        assert!(
            version::open_translation(&opened, &name).is_none(),
            "con alguien que lo escribe, el .mui no se abre"
        );
    }
}
