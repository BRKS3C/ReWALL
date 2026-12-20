//! La CLI `rewall` sobre la WFP real (prompt 13): `status`, `why <programa>` y `why --last` en
//! el mismo proceso, con el sistema de verdad, y `why --watch` como proceso aparte: explica un
//! descarte provocado con la sesión dinámica de los tests y, al recibir Ctrl+Break, cancela la
//! suscripción y sale con 0 (el prompt 13 pide que Ctrl+C cierre limpio).
//!
//! `why --watch` necesita `target\debug\rewall.exe`: `run-admin-tests.ps1` lo compila antes.

use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rewall_cli::{LiveSystem, exit, run};
use rewall_diag::Diagnosis;
use rewall_sys::console::send_ctrl_break;
use rewall_sys::wfp::test_support::{TEST_BLOCK_ADDR, TEST_BLOCK_PORT, TestBlockSession};

use super::require_admin;

/// `CREATE_NEW_PROCESS_GROUP`: el hijo es su propio grupo, para mandarle Ctrl+Break solo a él.
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Lo más que se espera a cada paso de `why --watch`.
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

fn rewall(args: &[&str]) -> (u8, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run(
        args.iter().map(OsString::from),
        &mut out,
        &mut err,
        &LiveSystem::new(),
    );
    (
        code,
        String::from_utf8(out).expect("UTF-8"),
        String::from_utf8(err).expect("UTF-8"),
    )
}

#[test]
fn status_en_vivo_dice_la_recogida_de_eventos() {
    require_admin();
    let (code, out, err) = rewall(&["status"]);
    assert_eq!(code, exit::OK, "{err}");
    assert!(out.starts_with("Estado de WFP en este PC."), "{out}");
    assert!(out.contains("Subcapas, de más a menos peso"), "{out}");
    assert!(
        out.contains("Activa: WFP registra") || out.contains("APAGADA"),
        "en vivo se comprueba la recogida de eventos:\n{out}"
    );
    let (code, json, err) = rewall(&["status", "--json"]);
    assert_eq!(code, exit::OK, "{err}");
    let report: rewall_diag::StatusReport = serde_json::from_str(&json).expect("JSON");
    println!(
        "status en vivo: {} subcapas, {} proveedores, {} huérfanos, {} empates",
        report.sublayers.len(),
        report.providers.len(),
        report.providers.iter().filter(|p| p.orphan).count(),
        report.ties.len()
    );
}

#[test]
fn why_en_vivo_explica_curl_de_windows() {
    require_admin();
    let curl = std::env::var("SystemRoot").expect("SystemRoot") + r"\System32\curl.exe";
    let (code, json, err) = rewall(&["why", &curl, "--json"]);
    assert_eq!(code, exit::OK, "{err}");
    let d: Diagnosis = serde_json::from_str(&json).expect("JSON");
    assert_eq!(
        d.program.path.as_deref().map(str::to_lowercase),
        Some(curl.to_lowercase())
    );
    assert!(
        d.program
            .nt_path
            .as_deref()
            .is_some_and(|p| p.starts_with(r"\device\"))
    );
    println!("why curl en vivo: {:?}", d.verdict);
}

#[test]
fn why_last_en_vivo_se_lee() {
    require_admin();
    let (code, json, err) = rewall(&["why", "--last", "--json"]);
    if code == exit::ERROR && err.contains("recogida de eventos está apagada") {
        println!("why --last: la recogida de eventos está apagada");
        return;
    }
    assert_eq!(code, exit::OK, "{err}");
    let value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    println!(
        "why --last en vivo: {} eventos, {} grupos que importan, {} de ruido",
        value["events"],
        value["relevant"].as_array().map_or(0, Vec::len),
        value["noise"].as_array().map_or(0, Vec::len)
    );
}

/// `target\debug\rewall.exe`: la primera carpeta por encima del ejecutable del test que lo
/// tenga (el test puede estar en `target\debug\deps` o en `target\debug\build\…\out`).
fn rewall_exe() -> PathBuf {
    let test = std::env::current_exe().expect("ruta del test");
    test.ancestors()
        .skip(1)
        .map(|dir| dir.join("rewall.exe"))
        .find(|exe| exe.is_file())
        .unwrap_or_else(|| PathBuf::from("rewall.exe"))
}

/// Lee las líneas de un flujo en otro hilo.
fn lines(stream: impl std::io::Read + Send + 'static) -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stream).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

/// Espera una línea que cumpla `wanted`; guarda todas en `seen`.
fn wait_line(
    rx: &Receiver<String>,
    seen: &mut Vec<String>,
    timeout: Duration,
    wanted: impl Fn(&str) -> bool,
) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(line) => {
                seen.push(line.clone());
                if wanted(&line) {
                    return Some(line);
                }
            }
            Err(_) => return None,
        }
    }
    None
}

#[test]
fn why_watch_explica_un_descarte_real_y_ctrl_break_cancela_la_suscripcion() {
    require_admin();
    let exe = rewall_exe();
    assert!(
        exe.exists(),
        "falta {}: compílalo con cargo build -p rewall-cli",
        exe.display()
    );
    let session = TestBlockSession::open().expect("se crea la sesión dinámica de prueba");
    let filter_id = session.filter_id();

    let mut child = Command::new(&exe)
        .args(["why", "--watch", "--json"])
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("se lanza rewall why --watch");
    let out = lines(child.stdout.take().expect("stdout"));
    let err = lines(child.stderr.take().expect("stderr"));
    let (mut out_seen, mut err_seen) = (Vec::new(), Vec::new());

    // Suscrito y vigilando Ctrl+C.
    let ready = wait_line(&err, &mut err_seen, STEP_TIMEOUT, |l| {
        l.contains("Vigilando los descartes")
    });
    if ready.is_none() {
        let _ = child.kill();
        panic!("rewall why --watch no empezó a vigilar: {err_seen:?}");
    }

    // Un descarte del filtro de prueba, explicado en una línea JSON. Se reintenta por si el
    // primero llegara antes de que la suscripción estuviera lista.
    let target = SocketAddr::from((TEST_BLOCK_ADDR, TEST_BLOCK_PORT));
    let is_ours = |line: &str| {
        serde_json::from_str::<serde_json::Value>(line)
            .ok()
            .and_then(|v| serde_json::from_value::<Diagnosis>(v["diagnosis"].clone()).ok())
            .is_some_and(|d| d.filter_id == Some(filter_id))
    };
    let mut explained = None;
    for _ in 0..5 {
        let _ = TcpStream::connect_timeout(&target, Duration::from_secs(2));
        explained = wait_line(&out, &mut out_seen, Duration::from_secs(6), is_ours);
        if explained.is_some() {
            break;
        }
    }
    if explained.is_none() {
        let _ = child.kill();
        panic!(
            "rewall why --watch no explicó el descarte del filtro {filter_id}: {} líneas",
            out_seen.len()
        );
    }

    // Ctrl+Break: sale con 0 y dice que canceló la suscripción.
    assert!(send_ctrl_break(child.id()), "Windows acepta el Ctrl+Break");
    let deadline = Instant::now() + STEP_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("estado del hijo") {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("rewall why --watch no salió tras Ctrl+Break: {err_seen:?}");
        }
        thread::sleep(Duration::from_millis(100));
    };
    let _ = wait_line(&err, &mut err_seen, Duration::from_secs(5), |l| {
        l.contains("Suscripción cancelada")
    });
    assert!(
        status.success(),
        "código de salida {status:?}: {err_seen:?}"
    );
    assert!(
        err_seen.iter().any(|l| l.contains("Suscripción cancelada")),
        "{err_seen:?}"
    );
    println!(
        "why --watch: {} líneas JSON, salida limpia tras Ctrl+Break",
        out_seen.len()
    );
    drop(session);
}
