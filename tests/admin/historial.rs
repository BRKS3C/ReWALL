//! El historial del servicio en `%ProgramData%` (prompt 26): su ACL de verdad, que sobreviva a reiniciar el
//! servicio (CA8), y lo que puede hacer antes un usuario sin administrador (P1): crear él la carpeta o poner un
//! enlace. Con la instalación de prueba de `servicio.rs`: la carpeta se llama `ReWALL-test-<proceso>-<n>`.
//!
//! Los permisos no se le preguntan a ReWALL, sino a `Get-Acl`, y lo que puede un usuario se prueba con un proceso
//! sin administrador ([`Unelevated`]).

use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime};

use rewall_diag::{DropGroups, EventClass, HistoryProblem, HistoryStatus, explain_event};
use rewall_ipc::{BlockEntry, PageLimit};
use rewall_model::identity::TEST_PROVIDER;
use rewall_model::{
    Direction, FolderProblem, NetEvent, NetEventKind, SnapshotParts, UtcTime, WfpSnapshot,
};
use rewall_service::history::Viewer;
use rewall_service::history_of;
use rewall_sys::LiveProbe;
use rewall_sys::test_support::unelevated::Unelevated;
use rewall_sys::wfp::test_support::TestBlockSession;

use crate::servicio::{PLENTY, Trial};
use crate::servicio_descartes::{connect_blocked, usage};
use crate::{TempDir, require_admin};

/// Los descartes llegan por lotes de un segundo, y hay que explicarlos.
const EXPLAINED: Duration = Duration::from_secs(5);

fn system32(program: &str) -> PathBuf {
    let root = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"));
    root.join("System32").join(program)
}

/// Intenta cada orden de PowerShell sin administrador, una detrás de otra. Devuelve si pudo con cada una.
fn as_user(commands: &[String]) -> Vec<bool> {
    let tries: String = commands
        .iter()
        .enumerate()
        .map(|(i, command)| format!("try {{ {command}; 'SI {i}' }} catch {{ 'NO {i}' }}; "))
        .collect();
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; {tries}"
    );
    let powershell = system32(r"WindowsPowerShell\v1.0\powershell.exe");
    let args = ["-NoProfile", "-NonInteractive", "-Command", &script];
    let (process, mut output) = Unelevated::spawn(&powershell, &args).expect("se lanza");
    let mut bytes = Vec::new();
    output.read_to_end(&mut bytes).expect("se lee");
    process.wait(PLENTY).expect("termina");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let answer = |i: usize| {
        let (yes, no) = (format!("SI {i}"), format!("NO {i}"));
        let mut answers = text
            .lines()
            .map(str::trim)
            .filter(|line| *line == yes || *line == no);
        answers
            .next()
            .unwrap_or_else(|| panic!("sin respuesta de {i}:\n{text}"))
            == yes
    };
    (0..commands.len()).map(answer).collect()
}

/// Lo que intenta un usuario con la carpeta del historial y uno de sus archivos.
fn attacks(folder: &Path, file: &Path) -> Vec<String> {
    let (d, f) = (folder.display(), file.display());
    let name = folder.file_name().expect("nombre").to_string_lossy();
    vec![
        format!("Get-ChildItem -LiteralPath '{d}'"),
        format!("Get-Content -LiteralPath '{f}' -TotalCount 1"),
        format!("Add-Content -LiteralPath '{f}' -Value 'x'"),
        format!("New-Item -ItemType File -Path '{d}\\nuevo'"),
        format!("New-Item -ItemType Directory -Path '{d}\\nueva'"),
        format!("icacls '{d}' /grant '*S-1-1-0:F'; if ($LASTEXITCODE) {{ throw 'icacls' }}"),
        format!(
            "Rename-Item -LiteralPath '{d}' '{name}-otra'; Rename-Item -LiteralPath '{d}-otra' '{name}'"
        ),
        format!("Remove-Item -LiteralPath '{f}' -Force"),
        format!("Remove-Item -LiteralPath '{d}' -Recurse -Force"),
    ]
}

/// El dueño y la ACL, en SDDL, según PowerShell.
fn sddl(path: &Path) -> String {
    let query = format!("(Get-Acl -LiteralPath '{}').Sddl", path.display());
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &query])
        .output()
        .expect("se ejecuta powershell");
    assert!(out.status.success(), "no se lee la ACL");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Lo que ha guardado un servicio que ya está parado.
fn saved(trial: &Trial) -> Vec<BlockEntry> {
    let history = history_of(&trial.name);
    let HistoryStatus {
        problem, damaged, ..
    } = history.status();
    assert_eq!((problem, damaged), (None, 0));
    let page = history.page(&Viewer::Administrator, None, PageLimit::MAX);
    assert_eq!((page.next, page.skipped), (None, 0));
    page.entries
}

/// Los bloqueos del filtro de los tests: en el PC puede haber otros mientras tanto.
fn ours(entries: Vec<BlockEntry>) -> Vec<BlockEntry> {
    let provider = TEST_PROVIDER.to_string();
    let is_ours = |entry: &BlockEntry| {
        let its = entry.diagnosis.provider.as_ref();
        its.is_some_and(|its| its.key.to_string() == provider)
    };
    entries.into_iter().filter(is_ours).collect()
}

/// CA7 y CA8: cincuenta intentos son una entrada, sigue ahí al reiniciar el servicio y sigue sumando. Cada uno
/// ve lo suyo (D19). Al quitarlo, no queda nada.
#[test]
fn el_historial_sigue_ahi_al_reiniciar_el_servicio() {
    require_admin();
    let trial = Trial::installed();
    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    let restart_after = |tries: usize| {
        for _ in 0..tries {
            connect_blocked();
        }
        thread::sleep(EXPLAINED);
        trial.service().stop(PLENTY).expect("se para");
    };
    restart_after(50);
    let first = ours(saved(&trial));
    assert_eq!(first.len(), 1, "una sola entrada");
    assert!(first[0].count >= 50, "{} veces", first[0].count);
    let own = std::env::current_exe().expect("este ejecutable");
    let own = own.file_name().expect("nombre").to_string_lossy();
    let program = first[0].diagnosis.program.nt_path.as_deref();
    let program = program.expect("tiene programa").to_lowercase();
    assert!(program.ends_with(&own.to_lowercase()), "{program}");

    trial.service().start(PLENTY).expect("arranca otra vez");
    thread::sleep(Duration::from_secs(2));
    restart_after(10);
    let second = ours(saved(&trial));
    assert_eq!(second.len(), 1, "la misma entrada");
    assert_eq!(second[0].id, first[0].id);
    assert!(second[0].count >= first[0].count + 10);
    assert_eq!(second[0].first_seen, first[0].first_seen);
    assert!(second[0].last_seen > first[0].last_seen);
    drop(block);

    // De este usuario: lo ve él, y otro no.
    let history = history_of(&trial.name);
    let seen_by = |sid: &str| {
        let viewer = Viewer::User(sid.to_owned());
        ours(history.page(&viewer, None, PageLimit::MAX).entries).len()
    };
    let out = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("se ejecuta whoami");
    let text = String::from_utf8_lossy(&out.stdout);
    let me = text.trim().rsplit('"').nth(1).expect("el SID");
    assert!(me.starts_with("S-1-5-21-"), "{me}");
    assert_eq!((seen_by(me), seen_by("S-1-5-21-1-2-3-1001")), (1, 0));
    drop(history);

    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

/// La carpeta y sus archivos son solo de SYSTEM y de los administradores, desde que se crean: un usuario no los
/// lee, no los cambia y no puede quitarlos de en medio, con el servicio en marcha o parado.
#[test]
fn un_usuario_no_entra_en_la_carpeta_del_historial() {
    require_admin();
    let trial = Trial::installed();
    crate::servicio::wait_until("que cree la carpeta", || trial.data.is_dir());
    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    connect_blocked();
    thread::sleep(EXPLAINED);
    drop(block);
    trial.service().stop(PLENTY).expect("se para");
    trial.service().start(PLENTY).expect("arranca");
    crate::servicio::wait_until("que la vuelva a abrir", || {
        fs::rename(&trial.data, trial.data.with_extension("otra")).is_err()
    });

    let folder = sddl(&trial.data);
    let (owner, dacl) = folder.split_once("D:").expect("tiene ACL");
    assert!(owner.starts_with("O:BA"), "{folder}");
    let dacl = dacl.replacen("PAI", "P", 1);
    assert_eq!(dacl, "P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    let files: Vec<PathBuf> = fs::read_dir(&trial.data)
        .expect("un administrador sí la lee")
        .map(|entry| entry.expect("se lee").path())
        .collect();
    assert!(!files.is_empty(), "se ha guardado algo");
    for file in &files {
        let file = sddl(file);
        let (_, dacl) = file.split_once("D:").expect("tiene ACL");
        assert!(dacl.ends_with("(A;ID;FA;;;SY)(A;ID;FA;;;BA)"), "{file}");
        assert_eq!(dacl.matches("(A;").count(), 2, "{file}");
    }

    // Lo mismo en una carpeta suya: si fallara siempre, no probaría nada.
    let own = TempDir::new("historial-usuario");
    let mine = own.path().join("suya");
    fs::create_dir(&mine).expect("se crea");
    fs::write(mine.join("archivo"), b"x").expect("se escribe");
    let tries = attacks(&mine, &mine.join("archivo"));
    assert_eq!(
        as_user(&tries),
        vec![true; tries.len()],
        "con lo suyo sí puede"
    );
    let tries = attacks(&trial.data, &files[0]);
    assert_eq!(
        as_user(&tries),
        vec![false; tries.len()],
        "en marcha: {tries:#?}"
    );
    trial.service().stop(PLENTY).expect("se para");
    assert_eq!(
        as_user(&tries),
        vec![false; tries.len()],
        "parado: {tries:#?}"
    );
    assert!(files.iter().all(|file| file.is_file()));
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

/// Con el servicio en marcha y un bloqueo de por medio, en `folder` no aparece ni desaparece nada. Al quitarlo,
/// tampoco.
fn is_not_used(trial: &Trial, folder: &Path, expected: &FolderProblem) {
    let list = || -> Vec<_> {
        let entries = fs::read_dir(folder).expect("se lee");
        entries.map(|entry| entry.unwrap().file_name()).collect()
    };
    let (before, acl) = (list(), sddl(folder));
    trial.install().expect("se instala igual");
    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    connect_blocked();
    thread::sleep(EXPLAINED);
    drop(block);
    trial
        .service()
        .stop(PLENTY)
        .expect("funciona sin historial en el disco");
    assert_eq!((list(), sddl(folder)), (before.clone(), acl.clone()));

    // Y se dice por qué.
    let why = expected.clone();
    let problem = history_of(&trial.name).status().problem;
    assert_eq!(problem, Some(HistoryProblem::Folder { why }));

    assert!(trial.uninstall().expect("se quita"), "no impide quitarlo");
    assert_eq!((list(), sddl(folder)), (before, acl), "no se toca");
}

/// P1: en `%ProgramData%` cualquiera puede crear la carpeta antes que ReWALL.
#[test]
fn la_carpeta_que_creo_antes_un_usuario_no_se_usa_ni_se_borra() {
    require_admin();
    let trial = Trial::new();
    let data = trial.data.display();
    let done = as_user(&[
        format!("New-Item -ItemType Directory -Path '{data}'"),
        format!("Set-Content -LiteralPath '{data}\\history-1.jsonl' -Value 'suyo'"),
    ]);
    assert_eq!(
        done,
        [true, true],
        "el usuario crea la carpeta y escribe en ella"
    );
    is_not_used(&trial, &trial.data, &FolderProblem::ForeignOwner);
    // Era suya: la quita él.
    let gone = as_user(&[format!("Remove-Item -LiteralPath '{data}' -Recurse -Force")]);
    assert_eq!(gone, [true]);
    trial.assert_nothing_left();
}

/// P1: un enlace a otra carpeta, para que el servicio escriba en ella o el desinstalador la borre. La de destino
/// es de Administradores, con la ACL que espera ReWALL: lo que no vale es el enlace.
#[test]
fn un_enlace_a_otra_carpeta_no_se_sigue() {
    require_admin();
    let trial = Trial::new();
    let elsewhere = Trial::new();
    drop(history_of(&elsewhere.name));
    fs::write(elsewhere.data.join("importante"), b"x").expect("se escribe");
    let (link, target) = (trial.data.display(), elsewhere.data.display());
    let made = as_user(&[format!(
        "New-Item -ItemType Junction -Path '{link}' -Target '{target}'"
    )]);
    assert_eq!(made, [true], "el usuario crea el enlace");
    is_not_used(&trial, &elsewhere.data, &FolderProblem::NotAFolder);
    let left = fs::symlink_metadata(&trial.data).expect("el enlace no es de ReWALL");
    assert!(left.file_type().is_symlink());
    fs::remove_dir(&trial.data).expect("se quita el enlace");
    trial.assert_nothing_left();
    assert!(elsewhere.data.join("importante").is_file());
    fs::remove_dir_all(&elsewhere.data).expect("se quita");
    elsewhere.assert_nothing_left();
}

/// Un administrador que entra en la carpeta con el Explorador le añade permisos: deja de usarse, porque ya no es
/// solo de los administradores, pero sigue siendo de ReWALL y al desinstalar se borra.
#[test]
fn con_otros_permisos_no_se_usa_pero_al_quitarlo_se_borra() {
    require_admin();
    let trial = Trial::installed();
    trial.service().stop(PLENTY).expect("se para");
    let done = Command::new("icacls")
        .arg(&trial.data)
        .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
        .output()
        .expect("se ejecuta icacls");
    assert!(done.status.success());
    let why = FolderProblem::OtherPermissions;
    let problem = history_of(&trial.name).status().problem;
    assert_eq!(problem, Some(HistoryProblem::Folder { why }));
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

/// Una carpeta que se borra al soltarla, también si el test falla.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Revisión de seguridad del prompt 26: muchos programas dejan que cualquiera modifique su carpeta de
/// `%ProgramData%`, aunque protejan algo de dentro. Un usuario le ponía el nombre de la de ReWALL, y al
/// desinstalar se borraba entera, con lo que él no podía borrar.
#[test]
fn regresion_la_carpeta_de_otro_programa_no_se_borra_al_desinstalar() {
    require_admin();
    let trial = Trial::new();
    let vendor = PathBuf::from(format!("{}-de-otro", trial.data.display()));
    let _cleanup = Cleanup(vendor.clone());
    let protected = vendor.join("protegida");
    fs::create_dir_all(&protected).expect("se crea");
    fs::write(protected.join("licencia"), b"x").expect("se escribe");
    for args in [
        vec![
            vendor.as_os_str(),
            "/grant".as_ref(),
            "*S-1-5-32-545:(OI)(CI)M".as_ref(),
        ],
        vec![
            protected.as_os_str(),
            "/inheritance:r".as_ref(),
            "/grant".as_ref(),
            "*S-1-5-32-544:(OI)(CI)F".as_ref(),
        ],
    ] {
        let done = Command::new("icacls")
            .args(args)
            .output()
            .expect("se ejecuta icacls");
        assert!(done.status.success());
    }
    let (from, to) = (vendor.display(), trial.data.display());
    let did = as_user(&[
        format!("Remove-Item -LiteralPath '{from}\\protegida' -Recurse -Force"),
        format!("Move-Item -LiteralPath '{from}' -Destination '{to}'"),
        format!("Set-Content -LiteralPath '{to}\\otro.txt' -Value 'x'"),
    ]);
    assert_eq!(
        did,
        [false, true, true],
        "no la borra, pero le cambia el nombre"
    );
    is_not_used(&trial, &trial.data, &FolderProblem::OtherPermissions);
    assert!(trial.data.join(r"protegida\licencia").is_file());
    assert!(
        !trial.uninstall().expect("no falla"),
        "no hay nada de ReWALL"
    );
    fs::remove_dir_all(&trial.data).expect("se quita");
    trial.assert_nothing_left();
}

/// R35 y D21: con los 10 MB llenos, el servicio arranca enseguida y no se queda con ellos en memoria.
#[test]
fn con_el_historial_lleno_gasta_poco() {
    require_admin();
    let trial = Trial::new();
    let mut history = history_of(&trial.name);
    let nothing = WfpSnapshot::new(SnapshotParts::default());
    for number in 0..12_000 {
        let event = NetEvent {
            time: UtcTime::from_system_time(SystemTime::now()),
            kind: NetEventKind::ClassifyDrop {
                filter_id: 1,
                layer_id: 48,
                direction: Direction::Outbound,
                is_loopback: false,
                reauth_reason: 0,
                original_profile: 0,
                current_profile: 0,
            },
            ip_protocol: Some(6),
            local_addr: None,
            remote_addr: Some([192, 0, 2, 1].into()),
            local_port: None,
            remote_port: Some(443),
            // Sin letra de unidad: no se mira en el disco.
            app_id: Some(format!(
                r"\device\no-existe\{}\{number}.exe",
                "x".repeat(300)
            )),
            user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
            package_sid: None,
        };
        let diagnosis = explain_event(&nothing, &event, &LiveProbe);
        let mut groups = DropGroups::new();
        groups.add_classified(event, EventClass::Relevant, true);
        history.record(&groups.groups()[0], &diagnosis);
        history.tick();
    }
    history.close();
    assert_eq!(history.status(), HistoryStatus::default());
    drop(history);
    let sizes = || -> u64 {
        let entries = fs::read_dir(&trial.data).expect("se lee");
        entries
            .map(|entry| entry.unwrap().metadata().unwrap().len())
            .sum()
    };
    let bytes = sizes();
    assert!((7_000_000..=10_000_000).contains(&bytes), "{bytes}");

    trial.install().expect("se instala");
    let process = trial.service().status().expect("se consulta").process;
    thread::sleep(Duration::from_secs(5));
    let (ram, cpu) = usage(process);
    println!(
        "historial: {:.1} MB en el disco; el servicio, {:.1} MB de RAM y {cpu:?} de CPU al arrancar",
        bytes as f64 / 1e6,
        ram as f64 / 1e6
    );
    assert!(ram < 20_000_000, "{ram}");
    trial.service().stop(PLENTY).expect("se para");
    assert!(sizes() <= 10_000_000);
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

/// Si se cortó después de quitar el servicio y sus programas, solo queda el historial.
#[test]
fn una_desinstalacion_cortada_se_termina_repitiendo_la_orden() {
    require_admin();
    let trial = Trial::installed();
    crate::servicio::wait_until("que cree la carpeta", || trial.data.is_dir());
    assert!(trial.uninstall().expect("se quita"));
    drop(history_of(&trial.name));
    assert!(trial.data.is_dir());
    assert!(trial.uninstall().expect("se quita lo que queda"));
    trial.assert_nothing_left();
    assert!(!trial.uninstall().expect("no falla"));
}
