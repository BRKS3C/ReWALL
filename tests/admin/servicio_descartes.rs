//! `rewall-service` vigilando la WFP real (prompt 25): explica un descarte provocado y enciende la recogida de
//! eventos, que al quitarlo queda como estaba. Con la instalación de prueba de `servicio.rs`.
//!
//! La recogida es de todo el PC: cada test la deja como la encontró, también si falla ([`Collection`]), y
//! `run-admin-tests.ps1` lo comprueba después.

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rewall_diag::{Case, Diagnosis, DropGroup};
use rewall_ipc::BlockId;
use rewall_model::UtcTime;
use rewall_model::identity::TEST_PROVIDER;
use rewall_service::watch::{Health, Listener, LiveSystem, watch};
use rewall_sys::service::{self, Host, parameter};
use rewall_sys::wfp::test_support::{TEST_BLOCK_ADDR, TEST_BLOCK_PORT, TestBlockSession};

use crate::require_admin;
use crate::servicio::{Collection, PLENTY, Report, Trial, report_path, wait_until};

/// No es un test: es lo que hace este ejecutable cuando Windows lo arranca como servicio. Vigila como
/// ReWALL y cuenta lo que explica.
#[test]
fn vigilante_en_otro_proceso() {
    if report_path().is_none() {
        return require_admin();
    }
    service::run(watch_and_tell).expect("lo arranca Windows");
}

fn watch_and_tell(host: &Host) -> Result<(), u32> {
    let mut report = Report::new().ok_or(1u32)?;
    host.ready();
    watch(&LiveSystem::new(host), &mut report);
    report.tell("parado");
    Ok(())
}

impl Listener for Report {
    fn explained(&mut self, group: &DropGroup, diagnosis: Diagnosis) -> Option<BlockId> {
        let filter = group.latest.filter_id().unwrap_or(0);
        let provider = diagnosis.provider.map(|provider| provider.key.to_string());
        let gone = diagnosis.case == Some(Case::FilterGone);
        let app = group.key.app_id.as_deref().unwrap_or("?");
        self.tell(&format!(
            "explicado: {filter} {} {gone} {app}",
            provider.unwrap_or_default()
        ));
        None
    }

    fn repeated(&mut self, _: BlockId, _: UtcTime) -> bool {
        true
    }

    fn health(&mut self, health: &Health) {
        self.tell(&format!("estado: {health:?}"));
    }
}

pub(crate) fn connect_blocked() {
    let target = SocketAddr::new(IpAddr::V4(TEST_BLOCK_ADDR), TEST_BLOCK_PORT);
    let blocked = TcpStream::connect_timeout(&target, Duration::from_secs(1));
    assert!(blocked.is_err(), "192.0.2.1 está bloqueada");
}

/// R13, de principio a fin. El filtro se crea con el servicio ya en marcha: es nuevo para él.
#[test]
fn una_conexion_bloqueada_acaba_explicada_con_su_proveedor() {
    require_admin();
    let trial = Trial::installed();
    let report = trial.run_instead("servicio_descartes::vigilante_en_otro_proceso");
    let read = || std::fs::read_to_string(&report).unwrap_or_default();
    wait_until("que empiece a recibir", || read().contains("estado: "));
    let first = read();
    assert!(first.contains("problem: None"), "{first}");
    assert!(first.contains("collecting: Some(true)"), "{first}");

    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    let id = block.filter_id();
    let line = |id: u64| {
        let start = format!("explicado: {id} ");
        let text = read();
        text.lines()
            .find_map(|line| line.strip_prefix(&start))
            .map(str::to_owned)
    };
    let started = Instant::now();
    connect_blocked();
    wait_until("que lo explique", || line(id).is_some());
    println!(
        "servicio: explicado {:?} después de conectar",
        started.elapsed()
    );
    let explained = line(id).expect("está");
    let expected = format!("{TEST_PROVIDER} false ");
    assert!(explained.starts_with(&expected), "{explained}");
    let own = std::env::current_exe().expect("este ejecutable");
    let own = own
        .file_name()
        .expect("nombre")
        .to_string_lossy()
        .to_lowercase();
    assert!(explained.ends_with(&own), "el programa: {explained}");

    // Uno que ya no existe cuando llega el descarte: WFP los entrega por lotes de un segundo.
    drop(block);
    let brief = TestBlockSession::open().expect("se crea otro");
    let gone = brief.filter_id();
    connect_blocked();
    drop(brief);
    wait_until("que explique el que ya no existe", || line(gone).is_some());
    let explained = line(gone).expect("está");
    assert!(explained.starts_with(" true "), "{explained}");

    let stopping = Instant::now();
    trial.service().stop(PLENTY).expect("se para");
    println!("servicio: vigilando, parado en {:?}", stopping.elapsed());
    assert!(read().contains("parado"));
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

/// CA13: el servicio de verdad la enciende y, al quitarlo, queda apagada. Las palabras clave no se tocan.
#[test]
fn la_recogida_apagada_se_enciende_y_al_quitarlo_queda_apagada() {
    require_admin();
    let _keep = Collection::keep();
    Collection::set(false);
    let off = Collection::status();
    assert_eq!(off.is_collecting(), Some(false));

    let trial = Trial::installed();
    wait_until("que la encienda", || {
        Collection::status().is_collecting() == Some(true)
    });
    assert_eq!(Collection::status().keywords, off.keywords);
    let noted = || parameter(&trial.name, "EventCollectionWasOff").expect("se lee");
    assert_eq!(noted(), Some(1), "lo deja apuntado");

    // Al reiniciarlo ya está encendida, y sigue sabiendo que no lo estaba.
    trial.service().stop(PLENTY).expect("se para");
    assert_eq!(Collection::status().is_collecting(), Some(true));
    trial.service().start(PLENTY).expect("arranca");
    assert_eq!(noted(), Some(1));

    assert!(trial.uninstall().expect("se quita"));
    assert_eq!(Collection::status(), off, "queda como estaba");
    trial.assert_nothing_left();
}

#[test]
fn la_recogida_encendida_sigue_encendida_al_quitarlo() {
    require_admin();
    let _keep = Collection::keep();
    Collection::set(true);
    let on = Collection::status();
    let trial = Trial::installed();
    trial.service().stop(PLENTY).expect("se para");
    let noted = parameter(&trial.name, "EventCollectionWasOff").expect("se lee");
    assert_eq!(noted, None);
    assert!(trial.uninstall().expect("se quita"));
    assert_eq!(Collection::status(), on);
    trial.assert_nothing_left();
}

/// La RAM privada en uso (la del Administrador de tareas), en bytes, y la CPU gastada desde que arrancó.
pub(crate) fn usage(process: u32) -> (u64, Duration) {
    let query = format!(
        "$p = Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter 'IDProcess={process}'; \
         \"$($p.WorkingSetPrivate) $($p.PercentProcessorTime)\""
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &query])
        .output()
        .expect("se ejecuta powershell");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut numbers = text.split_whitespace().map(|n| n.parse().expect("número"));
    let (ram, ticks) = (numbers.next(), numbers.next());
    // El contador va en unidades de 100 ns.
    let cpu = Duration::from_nanos(ticks.expect("CPU") * 100);
    (ram.expect("RAM"), cpu)
}

/// R35: menos de 20 MB y CPU casi a cero en reposo, y sin quedarse con más después de una ráfaga.
#[test]
fn en_reposo_gasta_poco_tambien_despues_de_una_rafaga() {
    const IDLE: Duration = Duration::from_secs(8);
    const PROGRAMS: usize = 40;
    const MB: u64 = 1_000_000;
    require_admin();
    let trial = Trial::installed();
    let process = trial.service().status().expect("se consulta").process;
    let measure = |when: &str| {
        let (_, before) = usage(process);
        let start = Instant::now();
        thread::sleep(IDLE);
        let (ram, after) = usage(process);
        let cpu = (after - before).as_secs_f64() / start.elapsed().as_secs_f64() * 100.0;
        println!(
            "servicio: {when}, {:.1} MB y {cpu:.2} % de un núcleo",
            ram as f64 / 1e6
        );
        assert!(ram < 20 * MB, "{when}: {ram} bytes");
        assert!(cpu < 1.0, "{when}: {cpu} % de CPU");
    };
    measure("recién arrancado");

    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    for _ in 0..2000 {
        connect_blocked();
    }
    // Muchos programas distintos: cada uno se mira y se explica.
    let curl = PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
        .join(r"System32\curl.exe");
    let url = format!("http://{TEST_BLOCK_ADDR}:{TEST_BLOCK_PORT}");
    let running: Vec<_> = (0..PROGRAMS)
        .map(|i| {
            let copy = trial.from.path().join(format!("programa-{i}.exe"));
            std::fs::copy(&curl, &copy).expect("se copia");
            Command::new(copy)
                .args(["--silent", "--noproxy", "*", "--max-time", "5", &url])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("se lanza")
        })
        .collect();
    for mut program in running {
        let status = program.wait().expect("termina");
        assert!(!status.success(), "está bloqueado");
    }
    // Los descartes llegan un segundo después.
    thread::sleep(Duration::from_secs(4));
    measure("después de una ráfaga");
    drop(block);
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}
