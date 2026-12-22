//! La CLI `rewall` sobre la WFP real (prompt 13): `status`, `why <programa>` y `why --last` en
//! el mismo proceso, con el sistema de verdad, y `why --watch` como proceso aparte: explica un
//! descarte provocado con la sesión dinámica de los tests y, al recibir Ctrl+Break, cancela la
//! suscripción y sale con 0 (el prompt 13 pide que Ctrl+C cierre limpio).
//!
//! `why --watch` necesita `target\debug\rewall.exe`: `run-admin-tests.ps1` lo compila antes.
//!
//! No dependen del idioma de este PC (R41): los del mismo proceso lo fijan, y el de `rewall.exe`
//! espera el que da Windows.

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
use rewall_model::Lang;
use rewall_sys::console::send_ctrl_break;
use rewall_sys::wfp::test_support::{TEST_BLOCK_ADDR, TEST_BLOCK_PORT, TestBlockSession};

use super::{cli_json, require_admin};

/// `CREATE_NEW_PROCESS_GROUP`: el hijo es su propio grupo, para mandarle Ctrl+Break solo a él.
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Lo más que se espera a cada paso de `why --watch`.
const STEP_TIMEOUT: Duration = Duration::from_secs(30);

/// En español, sea cual sea el idioma de Windows.
fn rewall(args: &[&str]) -> (u8, String, String) {
    rewall_in(Lang::Es, args)
}

fn rewall_in(lang: Lang, args: &[&str]) -> (u8, String, String) {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run(
        args.iter().map(OsString::from),
        &mut out,
        &mut err,
        &LiveSystem::with_lang(lang),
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
    let report = cli_json::status(serde_json::from_str(&json).expect("JSON"));
    println!(
        "status en vivo: {} subcapas, {} proveedores, {} huérfanos, {} empates",
        report.sublayers.len(),
        report.providers.len(),
        report.providers.iter().filter(|p| p.orphan).count(),
        report.ties.len()
    );
}

/// Las tres órdenes sobre la WFP real, también en inglés. Se mira la primera línea: lo demás lleva
/// nombres que pone cada programa, en su idioma.
#[test]
fn en_vivo_tambien_sale_en_ingles() {
    require_admin();
    let curl = std::env::var("SystemRoot").expect("SystemRoot") + r"\System32\curl.exe";
    for (args, wanted) in [
        (&["status"][..], "WFP state on this PC."),
        (&["why", &curl], "internet access"),
        (&["why", "--last"], "WFP log: "),
    ] {
        let (code, out, err) = rewall_in(Lang::En, args);
        if code == exit::ERROR && err.contains("event collection is off") {
            println!("{args:?}: la recogida de eventos está apagada");
            continue;
        }
        assert_eq!(code, exit::OK, "{args:?}: {err}");
        let first = out.lines().next().unwrap_or_default();
        assert!(first.contains(wanted), "{args:?}: {first}");
    }
}

#[test]
fn why_en_vivo_explica_curl_de_windows() {
    require_admin();
    let curl = std::env::var("SystemRoot").expect("SystemRoot") + r"\System32\curl.exe";
    let (code, json, err) = rewall(&["why", &curl, "--json"]);
    assert_eq!(code, exit::OK, "{err}");
    let d = cli_json::diagnosis(serde_json::from_str(&json).expect("JSON"));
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

/// `WSAEACCES`: lo que da conectar cuando un filtro de WFP lo bloquea.
const WSAEACCES: i32 = 10013;

/// Lo más que se espera a que el descarte aparezca en el registro de WFP.
const LOG_TIMEOUT: Duration = Duration::from_secs(30);

/// El grupo de `why --last --json` cuyo diagnóstico es el del filtro `filter_id`.
fn group_of(json: &str, filter_id: u64) -> Option<(u64, Diagnosis)> {
    let value: serde_json::Value = serde_json::from_str(json).expect("JSON de why --last");
    value["relevant"].as_array()?.iter().find_map(|group| {
        let d = cli_json::diagnosis(group["diagnosis"].clone());
        (d.filter_id == Some(filter_id)).then(|| (group["count"].as_u64().unwrap_or(0), d))
    })
}

/// CA5 (`PLANS.md`, "Criterios de aceptación de la fase 1"), de punta a punta: con la sesión
/// dinámica de los tests abierta, conectar a `192.0.2.1:9` da 10013, y `rewall why --last`
/// encuentra en el registro de WFP ese descarte, nombra el filtro de prueba, su subcapa y el
/// proveedor de los tests, y lo explica como caso B: un dueño instalado (una prueba en curso),
/// en una subcapa de menos peso (`0xFFFE`) que la de ReWALL (`0xFFFF`, D4). Ni ReWALL (F) ni
/// basura que borrar (D).
#[test]
fn ca5_why_last_explica_el_descarte_del_filtro_de_prueba() {
    use rewall_diag::{Case, OwnerCategory};
    use rewall_model::Key;
    use rewall_model::identity::{TEST_PROVIDER, TEST_SUBLAYER};
    use rewall_sys::wfp::test_support::TEST_SUBLAYER_WEIGHT;

    require_admin();
    let session = TestBlockSession::open().expect("se crea la sesión dinámica de prueba");
    let filter_id = session.filter_id();

    let target = SocketAddr::from((TEST_BLOCK_ADDR, TEST_BLOCK_PORT));
    let error = TcpStream::connect_timeout(&target, Duration::from_secs(5))
        .expect_err("el filtro de prueba bloquea la conexión");
    assert_eq!(
        error.raw_os_error(),
        Some(WSAEACCES),
        "conectar a {target} tiene que dar WSAEACCES (10013): {error}"
    );

    // El registro tarda un poco en tenerlo: se pregunta a `why --last --json` hasta que sale.
    let start = Instant::now();
    let (count, d) = loop {
        let (code, json, err) = rewall(&["why", "--last", "--json"]);
        assert_eq!(code, exit::OK, "why --last --json: {err}");
        if let Some(found) = group_of(&json, filter_id) {
            break found;
        }
        assert!(
            start.elapsed() < LOG_TIMEOUT,
            "why --last no encontró el descarte del filtro {filter_id} en {LOG_TIMEOUT:?}"
        );
        thread::sleep(Duration::from_millis(500));
    };
    println!(
        "CA5: why --last lo encontró tras {:?} ({count} descartes en el grupo)",
        start.elapsed()
    );
    assert!(count >= 1);

    // Lo que dice el diagnóstico.
    assert_eq!(d.case, Some(Case::ForeignBelow), "caso: {:?}", d.case);
    let filter = d.filter.as_ref().expect("el filtro de prueba existe");
    assert_eq!(filter.filter_id, filter_id);
    assert_eq!(filter.name, "ReWALL tests: bloquear TCP a 192.0.2.1:9");
    let sublayer = d.sublayer.as_ref().expect("la subcapa del filtro");
    assert_eq!(sublayer.key, Key::Guid(TEST_SUBLAYER));
    assert_eq!(sublayer.name, "ReWALL tests");
    assert_eq!(sublayer.weight, TEST_SUBLAYER_WEIGHT);
    let provider = d.provider.as_ref().expect("el proveedor del filtro");
    assert_eq!(provider.key, Key::Guid(TEST_PROVIDER));
    assert_eq!(provider.name, "ReWALL tests");
    let owner = d.owner.as_ref().expect("el dueño");
    assert_eq!(owner.category, OwnerCategory::RewallTests);
    let connection = d.connection.as_ref().expect("la conexión del descarte");
    assert_eq!(connection.ip_protocol, Some(6));
    assert_eq!(
        connection.remote_addr,
        Some(std::net::IpAddr::V4(TEST_BLOCK_ADDR))
    );
    assert_eq!(connection.remote_port, Some(TEST_BLOCK_PORT));

    // Y el texto que ve el usuario, en el bloque de ese descarte.
    let (code, text, err) = rewall(&["why", "--last"]);
    assert_eq!(code, exit::OK, "why --last: {err}");
    let block = text
        .split("── ")
        .find(|b| b.contains("«ReWALL tests: bloquear TCP a 192.0.2.1:9»"))
        .unwrap_or_else(|| panic!("el texto de why --last no nombra el filtro de prueba:\n{text}"));
    let flat = block.split_whitespace().collect::<Vec<_>>().join(" ");
    for wanted in [
        "a 192.0.2.1:9",
        "de los tests de ReWALL",
        "la subcapa «ReWALL tests», de peso 0xFFFE",
        "subcapa de peso 0xFFFF, más que esta",
    ] {
        assert!(flat.contains(wanted), "falta «{wanted}» en:\n{block}");
    }
    drop(session);
}

/// `true` si el filtro es del Firewall de Windows: su subcapa es una `FWPM_SUBLAYER_MPSSVC_*`
/// de `fwpmu.h` o su proveedor (el suyo o el de su subcapa) declara el servicio `mpssvc`. Se
/// decide sin la tabla de `rewall-diag`, que es lo que se prueba.
fn is_windows_firewall(
    snapshot: &rewall_model::WfpSnapshot,
    filter: &rewall_model::Filter,
) -> bool {
    let mpssvc_sublayer = filter
        .sublayer_key
        .guid()
        .and_then(rewall_model::known_name)
        .is_some_and(|n| n.starts_with("FWPM_SUBLAYER_MPSSVC"));
    let mpssvc_provider = snapshot
        .effective_provider(filter)
        .and_then(|k| snapshot.provider(k))
        .and_then(|p| p.service_name.as_deref())
        .is_some_and(|s| s.eq_ignore_ascii_case("mpssvc"));
    mpssvc_sublayer || mpssvc_provider
}

/// CA4 (`PLANS.md`, "Criterios de aceptación de la fase 1"), en este PC: cada descarte del
/// registro de WFP que hizo un filtro del Firewall de Windows (sus reglas, como "Query User", o
/// sus callouts, como "Port scan") se explica como caso A o E, también los que `why --last`
/// deja aparte como ruido; y en `why --last` el ruido va aparte, nunca entre lo que importa.
/// Si el registro no trae ninguno, lo dice (no se puede provocar sin tocar el Firewall de
/// Windows, y eso no se hace sin que el usuario lo pida).
#[test]
fn ca4_los_descartes_del_firewall_de_windows_son_caso_a_o_e() {
    use rewall_diag::{CachedProbe, Case, EventClass, classify_event, explain_event};
    use rewall_model::NetEventKind;

    require_admin();
    let engine = rewall_sys::wfp::Engine::open().expect("se abre el motor");
    let snapshot = engine.snapshot().expect("se lee la foto");
    let events = match engine.net_events() {
        Ok(events) => events,
        Err(e) => panic!("no se pudo leer el registro de eventos: {e}"),
    };
    let probe = CachedProbe::new(&rewall_sys::LiveProbe);
    let (mut relevant, mut noise) = (0usize, 0usize);
    for event in &events {
        let NetEventKind::ClassifyDrop { filter_id, .. } = event.kind else {
            continue;
        };
        let Some(filter) = snapshot.filter_by_id(filter_id) else {
            continue;
        };
        if !is_windows_firewall(&snapshot, filter) {
            continue;
        }
        let d = explain_event(&snapshot, event, &probe);
        assert!(
            matches!(d.case, Some(Case::WindowsFirewall | Case::Callout)),
            "el descarte del filtro {filter_id} («{}») del Firewall de Windows sale como caso {:?}",
            filter.name,
            d.case
        );
        match classify_event(event, &snapshot) {
            EventClass::Relevant => relevant += 1,
            EventClass::Noise(_) => noise += 1,
        }
    }
    println!(
        "CA4: {} eventos en el registro; del Firewall de Windows, {relevant} que importan y \
         {noise} de ruido, todos caso A o E",
        events.len()
    );

    // En `why --last`, lo que importa y el ruido no se mezclan.
    let (code, json, err) = rewall(&["why", "--last", "--json"]);
    assert_eq!(code, exit::OK, "why --last --json: {err}");
    let value: serde_json::Value = serde_json::from_str(&json).expect("JSON");
    for group in value["relevant"].as_array().expect("relevant") {
        let d = cli_json::diagnosis(group["diagnosis"].clone());
        assert!(d.filter_id.is_some(), "un grupo que importa sin filtro");
    }
    for group in value["noise"].as_array().expect("noise") {
        assert!(
            group.get("diagnosis").is_none(),
            "el ruido no se explica uno a uno"
        );
        assert!(
            group["class"]["noise"].is_string(),
            "ruido sin motivo: {group}"
        );
    }
    let (code, text, err) = rewall(&["why", "--last"]);
    assert_eq!(code, exit::OK, "why --last: {err}");
    let hidden: u64 = value["noise"]
        .as_array()
        .expect("noise")
        .iter()
        .filter_map(|g| g["count"].as_u64())
        .sum();
    if hidden > 0 {
        // Entre una orden y otra pueden llegar descartes nuevos o salir los viejos (el
        // registro es circular): se comprueba que el texto cuenta el ruido aparte, no cuánto.
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        let counted = flat.split("Ocultos: ").nth(1).and_then(|rest| {
            let (n, rest) = rest.split_once(' ')?;
            let n: u64 = n.parse().ok()?;
            (n > 0
                && (rest.starts_with("descartes de ruido")
                    || rest.starts_with("descarte de ruido")))
            .then_some(n)
        });
        assert!(counted.is_some(), "el ruido va aparte, contado:\n{text}");
    }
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

    // `rewall.exe` sale en el idioma de Windows, sea cual sea.
    let lang = rewall_sys::ui_lang();
    let watching = lang.pick("Vigilando los descartes", "Watching for drops");
    let canceled = lang.pick("Suscripción cancelada", "Subscription canceled");

    // Suscrito y vigilando Ctrl+C.
    let ready = wait_line(&err, &mut err_seen, STEP_TIMEOUT, |l| l.contains(watching));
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
            .filter(|v| v["diagnosis"].is_object())
            .map(|v| cli_json::diagnosis(v["diagnosis"].clone()))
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
        l.contains(canceled)
    });
    assert!(
        status.success(),
        "código de salida {status:?}: {err_seen:?}"
    );
    assert!(
        err_seen.iter().any(|l| l.contains(canceled)),
        "{err_seen:?}"
    );
    println!(
        "why --watch: {} líneas JSON, salida limpia tras Ctrl+Break",
        out_seen.len()
    );
    drop(session);
}
