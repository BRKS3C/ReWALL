//! Eventos de red de la WFP real (`rewall_sys::wfp`): el estado de la recogida, el registro y
//! un descarte provocado que llega por la suscripción.
//!
//! El descarte provocado usa la sesión **dinámica** de `wfp::test_support`: el proveedor y la
//! subcapa de los tests y un bloqueo fijo de TCP a `192.0.2.1:9` (dirección de documentación)
//! en `ALE_AUTH_CONNECT_V4`. Nada es persistente: Windows lo borra al cerrar la sesión o si el
//! proceso muere (`tests/README.md`, "Los tests que crean filtros usan sesiones WFP
//! dinámicas").

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rewall_diag::{EventClass, classify_event, group_events};
use rewall_model::identity::{TEST_PROVIDER, TEST_SUBLAYER};
use rewall_model::{
    ActionType, Direction, Key, NetEvent, NetEventKind, UtcTime, WfpSnapshot, flags,
    wellknown as wk,
};
use rewall_sys::wfp::test_support::{TEST_BLOCK_ADDR, TEST_BLOCK_PORT, TestBlockSession};
use rewall_sys::wfp::{self, Engine};

use crate::{TempDir, require_admin};

/// `WSAEACCES`: lo que devuelve `connect` cuando un filtro de WFP bloquea la conexión.
const WSAEACCES: i32 = 10013;

/// Lo más que se espera a que llegue el descarte por la suscripción o al registro.
const EVENT_TIMEOUT: Duration = Duration::from_secs(30);

fn now() -> UtcTime {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("la hora del sistema es posterior a 1970")
        .as_secs();
    UtcTime::from_unix_seconds(i64::try_from(seconds).expect("cabe en un i64"))
}

/// El `layerId` de `ALE_AUTH_CONNECT_V4` en este sistema.
fn connect_v4_id(snapshot: &WfpSnapshot) -> u16 {
    snapshot
        .layer(&Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4))
        .expect("la foto tiene ALE_AUTH_CONNECT_V4")
        .layer_id
}

fn is_drop_of(event: &NetEvent, filter_id: u64) -> bool {
    matches!(event.kind, NetEventKind::ClassifyDrop { filter_id: id, .. } if id == filter_id)
}

/// Lo que se puede comprobar de cualquier evento real: una fecha razonable y, si es un
/// descarte, una capa que existe.
fn check_event(event: &NetEvent, snapshot: &WfpSnapshot, now: UtcTime) {
    // Desde 2020 (el registro se vacía al reiniciar) y no más de un minuto en el futuro.
    assert!(
        event.time >= UtcTime::from_unix_seconds(1_577_836_800),
        "fecha imposible: {}",
        event.time
    );
    assert!(
        event.time.unix_seconds() <= now.unix_seconds() + 60,
        "fecha en el futuro: {} (ahora {now})",
        event.time
    );
    if let NetEventKind::ClassifyDrop { layer_id, .. } = event.kind {
        assert!(
            snapshot.layer_by_id(layer_id).is_some(),
            "el layerId {layer_id} de un descarte no está en la foto"
        );
    }
    if let Some(sid) = &event.user_sid {
        assert!(sid.starts_with("S-1-"), "SID de usuario raro: {sid}");
    }
}

/// Se leen el estado de la recogida y el registro sin errores. Si la recogida está apagada,
/// el registro tiene que decirlo con `FWP_E_NET_EVENTS_DISABLED` (lo que R09 tiene que
/// avisar). No cambia nada en WFP.
#[test]
fn se_leen_el_estado_de_la_recogida_y_el_registro() {
    require_admin();
    let engine = Engine::open().expect("se abre el motor");
    let status = engine
        .event_collection_status()
        .expect("como administrador se lee la recogida");
    println!(
        "recogida: {:?} (COLLECT_NET_EVENTS = {:?}), palabras clave {:?} = {:?}",
        status.is_collecting(),
        status.collect_net_events,
        status.keywords,
        status.keyword_names()
    );
    let start = Instant::now();
    let events = engine.net_events();
    let elapsed = start.elapsed();
    match status.is_collecting() {
        Some(true) => {
            let events = events.expect("con la recogida activa se lee el registro");
            let snapshot = engine.snapshot().expect("se lee la foto");
            let now = now();
            for event in &events {
                check_event(event, &snapshot, now);
            }
            let groups = group_events(events.iter().cloned(), &snapshot);
            println!(
                "registro: {} eventos en {elapsed:?}; {} grupos, {} que importan y {} de ruido",
                events.len(),
                groups.groups().len(),
                groups.relevant().count(),
                groups.noise().count()
            );
            // Eventos por clase (sin rutas ni direcciones: solo recuentos).
            let mut by_class = std::collections::BTreeMap::new();
            for group in groups.groups() {
                *by_class
                    .entry(format!("{:?}", group.class()))
                    .or_insert(0u64) += group.count;
            }
            println!("por clase: {by_class:?}");
            if let (Some(first), Some(last)) = (events.first(), events.last()) {
                println!("del {} al {}", first.time, last.time);
            }
        }
        Some(false) => {
            let error = events.expect_err("con la recogida apagada el registro no se lee");
            assert!(error.is_net_events_disabled(), "{error}");
            println!("la recogida de eventos está APAGADA: {error}");
        }
        None => panic!("FWPM_ENGINE_COLLECT_NET_EVENTS no es un FWP_UINT32: {status:?}"),
    }
}

/// Espera en la suscripción un descarte del filtro `filter_id`.
fn wait_for_drop(subscription: &wfp::NetEventSubscription, filter_id: u64) -> Option<NetEvent> {
    let deadline = Instant::now() + EVENT_TIMEOUT;
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        match subscription.recv_timeout(left) {
            Ok(event) if is_drop_of(&event, filter_id) => return Some(event),
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => return None,
        }
    }
}

/// Busca en el registro un descarte del filtro `filter_id`, mirando cada medio segundo.
fn wait_in_log(engine: &Engine, filter_id: u64) -> Option<NetEvent> {
    let deadline = Instant::now() + EVENT_TIMEOUT;
    loop {
        let events = engine.net_events().expect("se lee el registro");
        if let Some(event) = events.into_iter().find(|e| is_drop_of(e, filter_id)) {
            return Some(event);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Descarte provocado: con la sesión dinámica abierta y suscrito, conectar a `192.0.2.1:9` da
/// `WSAEACCES` y llega un `ClassifyDrop` del filtro de prueba en `ALE_AUTH_CONNECT_V4`, con la
/// conexión, el programa y la fecha bien convertidos. Mientras la sesión sigue abierta,
/// `filter_by_id` lo resuelve en la subcapa de los tests; al cerrarla, el filtro ya no existe.
#[test]
fn un_descarte_provocado_llega_por_la_suscripcion() {
    require_admin();
    let subscription = wfp::subscribe().expect("como administrador se suscribe");
    let session = TestBlockSession::open().expect("se crea la sesión dinámica de prueba");
    let filter_id = session.filter_id();

    // Mientras la sesión sigue abierta, otro motor (una sesión normal) resuelve el filtro.
    let engine = Engine::open().expect("se abre el motor");
    let filter = engine
        .filter_by_id(filter_id)
        .expect("se busca el filtro")
        .expect("el filtro de prueba existe mientras la sesión sigue abierta");
    assert_eq!(filter.sublayer_key, Key::Guid(TEST_SUBLAYER));
    assert_eq!(filter.provider_key, Some(Key::Guid(TEST_PROVIDER)));
    assert_eq!(
        filter.layer_key,
        Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4)
    );
    assert_eq!(filter.action.action_type, ActionType::Block);
    assert!(
        !filter.flags.contains(flags::filter::PERSISTENT)
            && !filter.flags.contains(flags::filter::BOOTTIME),
        "el filtro de prueba no puede ser persistente ni de arranque: {:?}",
        filter.flags
    );
    let snapshot = engine.snapshot().expect("se lee la foto");
    let connect_v4 = connect_v4_id(&snapshot);
    let sublayer = snapshot
        .sublayer(&Key::Guid(TEST_SUBLAYER))
        .expect("la subcapa de los tests existe mientras la sesión sigue abierta");
    assert_eq!(sublayer.provider_key, Some(Key::Guid(TEST_PROVIDER)));

    // Lo que ya estuviera en el canal no cuenta.
    while subscription.try_recv().is_ok() {}

    let before = now();
    let target = SocketAddr::from((TEST_BLOCK_ADDR, TEST_BLOCK_PORT));
    let error = TcpStream::connect_timeout(&target, Duration::from_secs(5))
        .expect_err("el filtro de prueba bloquea la conexión");
    let blocked_at = Instant::now();
    assert_eq!(
        error.raw_os_error(),
        Some(WSAEACCES),
        "conectar a {target} tiene que dar WSAEACCES (10013): {error}"
    );

    let event = wait_for_drop(&subscription, filter_id).unwrap_or_else(|| {
        panic!("no llegó el descarte del filtro {filter_id} en {EVENT_TIMEOUT:?}")
    });
    let delay = blocked_at.elapsed();
    println!("el descarte llegó por la suscripción en {delay:?}: {event:?}");

    let NetEventKind::ClassifyDrop {
        layer_id,
        direction,
        is_loopback,
        ..
    } = event.kind
    else {
        unreachable!("is_drop_of solo acepta ClassifyDrop");
    };
    assert_eq!(layer_id, connect_v4, "capa del descarte");
    assert_eq!(direction, Direction::Outbound);
    assert!(!is_loopback);
    assert_eq!(event.ip_protocol, Some(6));
    assert_eq!(event.remote_addr, Some(IpAddr::V4(TEST_BLOCK_ADDR)));
    assert_eq!(event.remote_port, Some(TEST_BLOCK_PORT));
    assert!(
        matches!(event.local_addr, Some(IpAddr::V4(_))),
        "dirección local: {:?}",
        event.local_addr
    );
    // El programa es este mismo ejecutable de tests, con su ruta NT.
    let exe = std::env::current_exe().expect("ruta del ejecutable de tests");
    let exe_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .expect("nombre del ejecutable")
        .to_lowercase();
    let app_id = event
        .app_id
        .as_deref()
        .expect("el descarte trae su programa");
    assert!(
        app_id.starts_with(r"\device\") && app_id.to_lowercase().ends_with(&exe_name),
        "appId {app_id:?} no es la ruta NT de {exe_name}"
    );
    // La fecha UTC del evento cae entre justo antes de conectar y ahora (con un margen de
    // un segundo por el redondeo a segundos).
    assert!(
        event.time.unix_seconds() >= before.unix_seconds() - 1
            && event.time.unix_seconds() <= now().unix_seconds() + 1,
        "fecha del evento {} fuera de [{before}, ahora]",
        event.time
    );
    check_event(&event, &snapshot, now());
    // Para el diagnóstico, este descarte importa.
    assert_eq!(classify_event(&event, &snapshot), EventClass::Relevant);

    // El mismo descarte está en el registro.
    let start = Instant::now();
    let logged = wait_in_log(&engine, filter_id)
        .unwrap_or_else(|| panic!("el descarte del filtro {filter_id} no apareció en el registro"));
    println!(
        "en el registro tras {:?} más; igual que el de la suscripción: {}",
        start.elapsed(),
        logged == event
    );
    assert_eq!(logged.remote_addr, event.remote_addr);
    assert_eq!(logged.app_id, event.app_id);

    assert_eq!(subscription.lost(), 0, "eventos perdidos en la suscripción");

    // Al cerrar la sesión, Windows borra el filtro, la subcapa y el proveedor.
    drop(session);
    assert_eq!(
        engine.filter_by_id(filter_id).expect("se busca el filtro"),
        None,
        "el filtro de prueba sigue existiendo tras cerrar la sesión dinámica"
    );
    let after = engine.snapshot().expect("se lee la foto");
    assert!(after.sublayer(&Key::Guid(TEST_SUBLAYER)).is_none());
    assert!(after.provider(&Key::Guid(TEST_PROVIDER)).is_none());
    assert!(
        after
            .filters()
            .iter()
            .all(|f| f.provider_key != Some(Key::Guid(TEST_PROVIDER))
                && f.sublayer_key != Key::Guid(TEST_SUBLAYER)),
        "queda algún filtro de los tests"
    );
    drop(subscription);
}

/// Letras que no son ASCII para el nombre de la carpeta: mayúsculas de varios alfabetos y las
/// que tienen trampa (el signo Kelvin y el de grados Ångström, cuya minúscula Unicode es `k` y
/// `å`; el Ohm; la `İ` turca, que da dos letras; una de título, una romana, una con círculo, una
/// de ancho completo y una fuera del plano básico, que en UTF-16 son dos unidades).
const LETTERS: &str = "\u{d1}\u{3a9}\u{416}\u{531}\u{1c90}\u{212a}\u{212b}\u{2126}\u{130}\u{1e9e}\u{1c5}\u{2167}\u{24b6}\u{ff21}\u{10400}";

/// Qué hace el kernel con las mayúsculas de la ruta en el `appId` (auditoría de la fase 1,
/// X-e45e7450ad). Una copia de `curl.exe` en una carpeta con [`LETTERS`], bloqueada por el
/// filtro de prueba:
/// - `LiveProbe::dos_to_nt_path` (como `FwpmGetAppIdFromFileName0`, `SKILLS.md`) solo pasa a
///   minúsculas las letras ASCII.
/// - El kernel pasa también otras a minúsculas, con su propia tabla: `Ñ` → `ñ`, pero el signo
///   Kelvin se queda (comprobado el 2026-12-22 en Windows 11).
/// - Cada letra del kernel es la de `dos_to_nt_path` o su [`rewall_diag::windows_fold`]: es lo
///   que hace falta para que el simulador diga "no" solo cuando WFP no puede casar las rutas.
#[test]
fn el_app_id_del_kernel_pliega_las_letras_con_su_propia_tabla() {
    require_admin();
    let dir = TempDir::new("app-id-letras");
    let folder = dir.path().join(format!("Carpeta {LETTERS}"));
    std::fs::create_dir(&folder).expect("se crea la carpeta con letras no ASCII");
    let system = std::env::var_os("SystemRoot").expect("existe %SystemRoot%");
    let curl = std::path::Path::new(&system).join(r"System32\curl.exe");
    let copy = folder.join("Curl.EXE");
    std::fs::copy(&curl, &copy).expect("se copia curl.exe");
    let dos_nt = rewall_sys::LiveProbe
        .dos_to_nt_path(&copy)
        .expect("la copia tiene ruta NT");

    let subscription = wfp::subscribe().expect("como administrador se suscribe");
    let session = TestBlockSession::open().expect("se crea la sesión dinámica de prueba");
    let filter_id = session.filter_id();
    while subscription.try_recv().is_ok() {}

    let url = format!("http://{TEST_BLOCK_ADDR}:{TEST_BLOCK_PORT}/");
    let status = std::process::Command::new(&copy)
        .args(["--silent", "--connect-timeout", "5", &url])
        .status()
        .expect("se ejecuta la copia de curl.exe");
    assert!(
        !status.success(),
        "el filtro de prueba no bloqueó a curl: {status}"
    );
    let event = wait_for_drop(&subscription, filter_id).unwrap_or_else(|| {
        panic!("no llegó el descarte del filtro {filter_id} en {EVENT_TIMEOUT:?}")
    });
    drop(session);
    drop(subscription);

    let kernel = event
        .app_id
        .as_deref()
        .expect("el descarte trae su programa")
        .trim_end_matches('\0');
    let changed: Vec<String> = dos_nt
        .chars()
        .zip(kernel.chars())
        .filter(|(d, k)| d != k)
        .map(|(d, k)| format!("U+{:04X}->U+{:04X}", u32::from(d), u32::from(k)))
        .collect();
    println!("appId del kernel: {kernel:?}; dos_to_nt_path: {dos_nt:?}; cambia: {changed:?}");

    // dos_to_nt_path: las ASCII en minúsculas y las demás, tal cual.
    assert!(
        dos_nt.ends_with(&format!("\\carpeta {LETTERS}\\curl.exe")),
        "{dos_nt:?}"
    );
    // El kernel: la misma ruta, letra a letra, con cada una tal cual o en su windows_fold.
    assert_eq!(kernel.chars().count(), dos_nt.chars().count(), "{kernel:?}");
    for (d, k) in dos_nt.chars().zip(kernel.chars()) {
        assert!(
            k == d || k == rewall_diag::windows_fold(d),
            "el kernel escribe U+{:04X} como U+{:04X}, que no es ni ella ni su windows_fold",
            u32::from(d),
            u32::from(k)
        );
    }
    assert_eq!(
        rewall_diag::app_id_key(kernel),
        rewall_diag::app_id_key(&dos_nt)
    );
    // Lo que se comprobó: la Ñ pasa a ñ y el signo Kelvin se queda.
    assert!(
        kernel.contains('\u{f1}') && !kernel.contains('\u{d1}'),
        "{kernel:?}"
    );
    assert!(kernel.contains('\u{212a}'), "{kernel:?}");
}
