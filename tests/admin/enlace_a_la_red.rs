//! Enlaces simbólicos a la red: `LiveProbe` no los sigue (pendiente del prompt 10b).
//!
//! El `appId` de un evento es la ruta del proceso, y la carpeta donde está la puede controlar el
//! usuario. Si ReWALL siguiera un enlace simbólico a `\\atacante\recurso`, Windows intentaría
//! autenticarse ante ese equipo por SMB. Sin el Modo de desarrollador solo un administrador crea
//! enlaces simbólicos (los *junctions* sin privilegios se prueban en `integration/live_probe.rs`).
//!
//! El destino es `\\192.0.2.1\recurso` (TEST-NET-1, RFC 5737: nadie responde). Si alguna
//! consulta siguiera el enlace, SMB tardaría muchos segundos en rendirse: por eso cada una tiene
//! que responder en menos de 1 s, además de decir "no se sabe" por el enlace.
//!
//! Lo mismo vale para la copia de `--state` (prompt 14c4, hallazgo `X-e3ce282cb3`): su ruta la
//! escribe el usuario, pero puede estar en una carpeta donde escribe otra cuenta.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use rewall_cli::{LiveSystem, exit, run};
use rewall_model::{Lang, ProbeError, SystemProbe};
use rewall_sys::LiveProbe;

use crate::{TempDir, require_admin};

const SHARE: &str = r"\\192.0.2.1\recurso";

/// Lo más que puede tardar una consulta: seguir el enlace por SMB tardaría mucho más.
const LIMIT: Duration = Duration::from_secs(1);

/// Una carpeta de `%TEMP%` con `Red` (enlace simbólico de carpeta a [`SHARE`]) y `x.exe`
/// (enlace simbólico de archivo a `SHARE\x.exe`). Crearlos no toca la red. Al soltarla se
/// borran los dos enlaces (no lo que señalan) y la carpeta.
struct NetworkLinks {
    dir: TempDir,
    dir_link: PathBuf,
    file_link: PathBuf,
}

impl NetworkLinks {
    fn new(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let dir_link = dir.path().join("Red");
        let file_link = dir.path().join("x.exe");
        std::os::windows::fs::symlink_dir(SHARE, &dir_link)
            .expect("como administrador se crea un enlace simbólico de carpeta");
        std::os::windows::fs::symlink_file(format!(r"{SHARE}\x.exe"), &file_link)
            .expect("como administrador se crea un enlace simbólico de archivo");
        Self {
            dir,
            dir_link,
            file_link,
        }
    }
}

impl Drop for NetworkLinks {
    fn drop(&mut self) {
        // `remove_dir` y `remove_file` borran el enlace, sin seguirlo. Después, al soltarse el
        // campo `dir`, `TempDir` borra la carpeta.
        let _ = std::fs::remove_dir(&self.dir_link);
        let _ = std::fs::remove_file(&self.file_link);
    }
}

/// Hace una consulta y falla si tarda [`LIMIT`] o más.
fn timed<R>(what: &str, path: &Path, query: impl FnOnce() -> R) -> R {
    let start = Instant::now();
    let result = query();
    let elapsed = start.elapsed();
    println!("{what}(enlace a la red): {elapsed:?}");
    assert!(
        elapsed < LIMIT,
        "{what}({}) tardó {elapsed:?}: parece que siguió el enlace hasta la red",
        path.display()
    );
    result
}

/// "No se sabe", y el motivo habla del enlace.
fn assert_unknown_by_link(what: &str, path: &Path, error: &ProbeError) {
    assert!(
        error.reason.to_string().contains("enlace"),
        "{what}({}): el motivo no habla del enlace: {error}",
        path.display()
    );
}

/// Las tres consultas que abren una ruta, sobre una que pasa por un enlace a la red.
fn assert_not_followed(path: &Path) {
    let error = timed("program_identity", path, || {
        LiveProbe.program_identity(path)
    })
    .expect_err("el enlace no se sigue: no se sabe");
    assert_unknown_by_link("program_identity", path, &error);

    let error = timed("file_exists", path, || LiveProbe.file_exists(path))
        .expect_err("el enlace no se sigue: no se sabe");
    assert_unknown_by_link("file_exists", path, &error);

    let error = timed("dos_to_nt_path", path, || LiveProbe.dos_to_nt_path(path))
        .expect_err("el enlace no se sigue: no se sabe");
    assert_unknown_by_link("dos_to_nt_path", path, &error);
}

#[test]
fn un_enlace_simbolico_de_carpeta_a_la_red_en_medio_de_la_ruta_no_se_sigue() {
    require_admin();
    let links = NetworkLinks::new("enlace-carpeta");
    assert_not_followed(&links.dir_link.join("x.exe"));
    // Y el propio enlace como último elemento.
    assert_not_followed(&links.dir_link);
}

#[test]
fn un_enlace_simbolico_de_archivo_a_la_red_al_final_de_la_ruta_no_se_sigue() {
    require_admin();
    let links = NetworkLinks::new("enlace-archivo");
    assert_not_followed(&links.file_link);
}

#[test]
fn los_enlaces_a_la_red_se_borran_al_acabar() {
    require_admin();
    let links = NetworkLinks::new("enlace-borrado");
    let root = links.dir.path().to_owned();
    assert!(
        std::fs::symlink_metadata(&links.dir_link)
            .expect("existe el enlace de carpeta")
            .file_type()
            .is_symlink()
    );
    drop(links);
    assert!(
        std::fs::symlink_metadata(&root).is_err(),
        "la carpeta temporal se borra con sus enlaces: {}",
        root.display()
    );
}

/// `rewall status --state <path>` en otro hilo: el código de salida y la salida de errores. Falla
/// si tarda [`LIMIT`] o más (si siguió el enlace, el hilo se queda esperando a SMB, y se deja).
fn status_with_copy(path: PathBuf) -> (u8, String) {
    let shown = path.display().to_string();
    let (sender, receiver) = mpsc::channel();
    let start = Instant::now();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let args = [OsString::from("status"), "--state".into(), path.into()];
        let code = run(args, &mut out, &mut err, &LiveSystem::with_lang(Lang::Es));
        let _ = sender.send((code, String::from_utf8_lossy(&err).into_owned()));
    });
    let result = receiver.recv_timeout(LIMIT);
    let elapsed = start.elapsed();
    println!("status --state (enlace a la red): {elapsed:?}");
    result.unwrap_or_else(|_| {
        panic!(
            "status --state {shown} tardó {LIMIT:?} o más: parece que siguió el enlace hasta la red"
        )
    })
}

#[test]
fn la_copia_de_state_no_sigue_un_enlace_a_la_red() {
    require_admin();
    let links = NetworkLinks::new("enlace-copia");
    // El enlace de archivo como copia (el nombre da igual) y una copia detrás del de carpeta. El
    // motivo se busca entero: la carpeta temporal también lleva la palabra «enlace».
    for path in [links.file_link.clone(), links.dir_link.join("state.xml")] {
        let (code, err) = status_with_copy(path.clone());
        assert_eq!(code, exit::ERROR, "{}: {err}", path.display());
        assert!(
            err.contains("ReWALL no sigue enlaces"),
            "{}: {err}",
            path.display()
        );
    }
}

/// Hallazgo `F-cb38444509`: una carpeta ya comprobada se convierte en enlace simbólico antes de
/// abrir lo de dentro, relativo a su handle. No se sigue, ni a otra carpeta del equipo ni a la red.
#[test]
fn una_carpeta_convertida_en_enlace_simbolico_tras_comprobarla_no_se_sigue() {
    use rewall_sys::test_support::{Link, open_after_linking};

    require_admin();
    let dir = TempDir::new("enlace-tardio");
    let target = dir.path().join("de-otro");
    std::fs::create_dir(&target).expect("se crea el destino");
    std::fs::write(target.join("x.exe"), b"MZ").expect("se crea el archivo");
    let local = format!(r"\??\{}", target.display());
    let network = r"\??\UNC\192.0.2.1\recurso".to_owned();
    for (tag, substitute) in [("local", local), ("red", network)] {
        let folder = dir.path().join(tag);
        std::fs::create_dir(&folder).expect("se crea la carpeta");
        let start = Instant::now();
        let result = open_after_linking(&folder, "x.exe", Link::Symlink(&substitute));
        let took = start.elapsed();
        // Borra el enlace, sin seguirlo, antes de comprobar nada.
        std::fs::remove_dir(&folder).expect("se quita el enlace");
        assert_eq!(result, Err(rewall_model::ProbeReason::Link), "{tag}");
        assert!(took < LIMIT, "{tag}: {took:?}: se siguió el enlace");
    }
}
