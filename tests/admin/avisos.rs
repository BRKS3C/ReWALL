//! Los avisos con la WFP real (prompt 27): un programa que reintenta da un solo aviso, y lo que se guarda de
//! ellos se va con ReWALL. Con la instalación de prueba de `servicio.rs`.

use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use rewall_service::alerts::{Alert, Alerts, Delivery};
use rewall_service::desk::Desk;
use rewall_service::history_of;
use rewall_service::watch::{LiveSystem, System as _, watch};
use rewall_sys::LiveProbe;
use rewall_sys::service::{self, Host};
use rewall_sys::wfp::test_support::TestBlockSession;

use crate::require_admin;
use crate::servicio::{PLENTY, Report, Trial, report_path, wait_until};
use crate::servicio_descartes::connect_blocked;

/// Los descartes llegan por lotes de un segundo, hay que explicarlos y el aviso se junta con los siguientes.
const ALERTED: Duration = Duration::from_secs(8);

/// No es un test: es lo que hace este ejecutable cuando Windows lo arranca como servicio. Vigila y avisa
/// como ReWALL, y cuenta los avisos.
#[test]
fn avisador_en_otro_proceso() {
    if report_path().is_none() {
        return require_admin();
    }
    service::run(watch_and_alert).expect("lo arranca Windows");
}

fn line(delivery: &Delivery) -> String {
    match &delivery.alert {
        Alert::Show(named) => format!("aviso: show {}", named.program),
        Alert::Update(named) => format!("aviso: update {}", named.program),
        Alert::Many { blocks, more } => {
            let programs: Vec<&str> = blocks.iter().map(|b| b.program.as_str()).collect();
            format!("aviso: many {more} {}", programs.join(" "))
        }
    }
}

fn watch_and_alert(host: &Host) -> Result<(), u32> {
    let mut report = Report::new().ok_or(1u32)?;
    host.ready();
    let system = LiveSystem::new(host);
    let root = PathBuf::from(std::env::var_os("SystemRoot").ok_or(2u32)?);
    let curl = LiveProbe.dos_to_nt_path(&root.join(r"System32\curl.exe"));
    let protected = system.protected();
    report.tell(&format!(
        "protegidas: {}",
        curl.is_ok_and(|curl| protected.contains(&curl))
    ));
    let mut desk = Desk::new(
        history_of(host.name()),
        Alerts::open(None),
        protected,
        Instant::now,
        |delivery| report.tell(&line(&delivery)),
    );
    watch(&system, &mut desk);
    desk.close();
    Ok(())
}

/// CA7, con el filtro de los tests: sesenta intentos, un aviso.
#[test]
fn un_programa_que_reintenta_da_un_solo_aviso() {
    require_admin();
    let trial = Trial::installed();
    let report = trial.run_instead("avisos::avisador_en_otro_proceso");
    let read = || std::fs::read_to_string(&report).unwrap_or_default();
    wait_until("que arranque", || read().contains("protegidas: "));
    assert!(read().contains("protegidas: true"), "como LocalSystem");
    // Antes de provocar nada, que esté suscrito.
    thread::sleep(Duration::from_secs(3));

    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    for _ in 0..50 {
        connect_blocked();
    }
    thread::sleep(ALERTED);
    for _ in 0..10 {
        connect_blocked();
    }
    thread::sleep(ALERTED);
    drop(block);
    trial.service().stop(PLENTY).expect("se para");

    let own = std::env::current_exe().expect("este ejecutable");
    let own = own.file_name().expect("nombre").to_string_lossy();
    let own = own.to_lowercase();
    let text = read();
    let mine: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("aviso: ") && line.contains(&own))
        .collect();
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert!(mine[0].starts_with("aviso: show "), "{mine:?}");

    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

/// El servicio de verdad guarda lo de los avisos junto al historial y, al quitarlo, no queda nada.
#[test]
fn lo_que_se_guarda_de_los_avisos_se_va_con_rewall() {
    require_admin();
    let trial = Trial::installed();
    wait_until("que cree la carpeta", || trial.data.is_dir());
    thread::sleep(Duration::from_secs(2));
    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    connect_blocked();
    thread::sleep(ALERTED);
    drop(block);
    trial.service().stop(PLENTY).expect("se para");
    let state = trial.data.join("alerts.json");
    assert!(state.is_file(), "se ha guardado");

    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}
