//! Tests del clasificador de ruido (R08) y de la agrupación, con eventos sintéticos. Lo que se
//! espera sale de R08 (`PLANS.md`) y de lo que se vio en este PC (`SKILLS.md`, prueba de
//! concepto `wfp-read`): no del código.

use std::net::IpAddr;

use rewall_model::{
    ActionType, Direction, Filter, FilterAction, Flags, Guid, Key, LayerInfo, NetEvent,
    NetEventKind, RequestedWeight, SnapshotParts, UtcTime, WfpSnapshot, wellknown as wk,
};

use super::*;
use crate::{LayerSummary, explain_event};
use rewall_model::ProbeReason;

const SVCHOST: &str = r"\device\harddiskvolume3\windows\system32\svchost.exe";
const FIREFOX: &str = r"\device\harddiskvolume3\program files\mozilla firefox\firefox.exe";
const SERVER: &str = r"\device\harddiskvolume3\juegos\servidor\server.exe";

// `layerId` de cada capa, como los de Windows (`FWPS_LAYER_*`).
const CONNECT_V4: u16 = 48;
const CONNECT_V4_DISCARD: u16 = 49;
const CONNECT_V6: u16 = 50;
const RECV_ACCEPT_V4: u16 = 44;
const RECV_ACCEPT_V6: u16 = 46;
const RESOURCE_V4: u16 = 36;
const LISTEN_V6: u16 = 42;
const FLOW_V4: u16 = 52;
const INBOUND_TRANSPORT_V4: u16 = 12;
const INBOUND_TRANSPORT_V4_DISCARD: u16 = 13;
const INBOUND_TRANSPORT_V6_DISCARD: u16 = 15;
/// `FWPM_LAYER_STREAM_V4`: está en la foto, pero no en la tabla de capas de ReWALL.
const STREAM_V4: u16 = 20;
/// Un `layerId` que la foto no tiene.
const MISSING_LAYER: u16 = 999;

/// El filtro "Port Scanning Prevention Filter", con su callout `…_SILENT_DROP`.
const PORT_SCAN_FILTER: u64 = 70_000;
/// Un bloqueo cualquiera.
const BLOCK_FILTER: u64 = 70_001;

fn layer(key: Guid, layer_id: u16) -> LayerInfo {
    LayerInfo {
        key: Key::Guid(key),
        layer_id,
        name: String::new(),
    }
}

fn filter(id: u64, layer: Guid, action: FilterAction) -> Filter {
    Filter {
        filter_id: id,
        key: Key::Guid(Guid::from_u128(u128::from(id))),
        name: format!("filtro {id}"),
        description: String::new(),
        flags: Flags::default(),
        provider_key: None,
        layer_key: Key::Guid(layer),
        sublayer_key: Key::Guid(wk::FWPM_SUBLAYER_MPSSVC_WF),
        weight: RequestedWeight::Auto,
        effective_weight: 0,
        action,
        conditions: Vec::new(),
    }
}

fn snapshot() -> WfpSnapshot {
    let silent_drop = FilterAction {
        action_type: ActionType::CalloutTerminating,
        callout_key: Some(Key::Guid(
            wk::FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP,
        )),
    };
    WfpSnapshot::new(SnapshotParts {
        providers: Vec::new(),
        sublayers: Vec::new(),
        layers: vec![
            layer(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4, CONNECT_V4),
            layer(
                wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD,
                CONNECT_V4_DISCARD,
            ),
            layer(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V6, CONNECT_V6),
            layer(wk::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, RECV_ACCEPT_V4),
            layer(wk::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, RECV_ACCEPT_V6),
            layer(wk::FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4, RESOURCE_V4),
            layer(wk::FWPM_LAYER_ALE_AUTH_LISTEN_V6, LISTEN_V6),
            layer(wk::FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4, FLOW_V4),
            layer(wk::FWPM_LAYER_INBOUND_TRANSPORT_V4, INBOUND_TRANSPORT_V4),
            layer(
                wk::FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
                INBOUND_TRANSPORT_V4_DISCARD,
            ),
            layer(
                wk::FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
                INBOUND_TRANSPORT_V6_DISCARD,
            ),
            layer(wk::FWPM_LAYER_STREAM_V4, STREAM_V4),
        ],
        filters: vec![
            filter(
                PORT_SCAN_FILTER,
                wk::FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
                silent_drop,
            ),
            filter(
                BLOCK_FILTER,
                wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FilterAction::new(ActionType::Block),
            ),
        ],
    })
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("dirección de prueba")
}

/// Un descarte en la capa `layer_id` por el filtro `filter_id`, sin más datos.
fn drop(layer_id: u16, filter_id: u64, direction: Direction) -> NetEvent {
    NetEvent {
        time: UtcTime::from_unix_seconds(1_797_613_014),
        kind: NetEventKind::ClassifyDrop {
            filter_id,
            layer_id,
            direction,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        },
        ip_protocol: None,
        local_addr: None,
        remote_addr: None,
        local_port: None,
        remote_port: None,
        app_id: None,
        user_sid: None,
        package_sid: None,
    }
}

/// Una conexión de salida de `app` hacia `remote:port`.
fn outbound(layer_id: u16, app: Option<&str>, protocol: u8, remote: &str, port: u16) -> NetEvent {
    NetEvent {
        ip_protocol: Some(protocol),
        local_addr: Some(ip("192.168.1.10")),
        local_port: Some(50_000),
        remote_addr: Some(ip(remote)),
        remote_port: Some(port),
        app_id: app.map(str::to_owned),
        ..drop(layer_id, BLOCK_FILTER, Direction::Outbound)
    }
}

/// Un tráfico que entra desde `remote:remote_port` hacia `local:local_port`.
fn inbound(
    layer_id: u16,
    app: Option<&str>,
    protocol: u8,
    (local, local_port): (&str, u16),
    (remote, remote_port): (&str, u16),
) -> NetEvent {
    NetEvent {
        ip_protocol: Some(protocol),
        local_addr: Some(ip(local)),
        local_port: Some(local_port),
        remote_addr: Some(ip(remote)),
        remote_port: Some(remote_port),
        app_id: app.map(str::to_owned),
        ..drop(layer_id, BLOCK_FILTER, Direction::Inbound)
    }
}

fn class(event: &NetEvent) -> EventClass {
    classify_event(event, &snapshot())
}

fn noise(reason: NoiseReason) -> EventClass {
    EventClass::Noise(reason)
}

const TCP: u8 = 6;

#[test]
fn importan_los_descartes_con_programa_en_las_capas_de_conexion() {
    // Salida, v4 y v6.
    assert_eq!(
        class(&outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", 443)),
        EventClass::Relevant
    );
    assert_eq!(
        class(&outbound(
            CONNECT_V6,
            Some(FIREFOX),
            TCP,
            "2001:db8::1",
            443
        )),
        EventClass::Relevant
    );
    // Entrada a un programa que escucha (un servidor de juegos).
    assert_eq!(
        class(&inbound(
            RECV_ACCEPT_V4,
            Some(SERVER),
            TCP,
            ("192.168.1.10", 25_565),
            ("198.51.100.7", 61_000)
        )),
        EventClass::Relevant
    );
    assert_eq!(
        class(&inbound(
            RECV_ACCEPT_V6,
            Some(SERVER),
            TCP,
            ("2001:db8::10", 25_565),
            ("2001:db8::7", 61_000)
        )),
        EventClass::Relevant
    );
    // Abrir un puerto o ponerse a escuchar.
    let mut resource = outbound(RESOURCE_V4, Some(SERVER), TCP, "0.0.0.0", 0);
    resource.kind = drop(RESOURCE_V4, BLOCK_FILTER, Direction::Other(0)).kind;
    assert_eq!(class(&resource), EventClass::Relevant);
    let mut listen = drop(LISTEN_V6, BLOCK_FILTER, Direction::Other(0));
    listen.app_id = Some(SERVER.into());
    assert_eq!(class(&listen), EventClass::Relevant);
    // Loopback también importa: un programa sin acceso a un servidor local.
    let mut loopback = outbound(CONNECT_V4, Some(FIREFOX), TCP, "127.0.0.1", 8080);
    if let NetEventKind::ClassifyDrop { is_loopback, .. } = &mut loopback.kind {
        *is_loopback = true;
    }
    assert_eq!(class(&loopback), EventClass::Relevant);
}

#[test]
fn lo_de_entrada_sin_programa_es_ruido() {
    let event = inbound(
        INBOUND_TRANSPORT_V4,
        None,
        TCP,
        ("192.168.1.10", 49_800),
        ("203.0.113.5", 443),
    );
    assert_eq!(class(&event), noise(NoiseReason::InboundWithoutApp));
    // Lo mismo en una capa de conexión y con un `appId` vacío.
    let mut empty_app = inbound(
        RECV_ACCEPT_V4,
        Some(""),
        TCP,
        ("192.168.1.10", 445),
        ("192.168.1.20", 50_000),
    );
    assert_eq!(class(&empty_app), noise(NoiseReason::InboundWithoutApp));
    // Sin dirección conocida, la capa dice que es de entrada.
    empty_app.kind = drop(RECV_ACCEPT_V4, BLOCK_FILTER, Direction::Other(0)).kind;
    assert_eq!(class(&empty_app), noise(NoiseReason::InboundWithoutApp));
}

#[test]
fn sin_programa_de_salida_tambien_es_ruido() {
    assert_eq!(
        class(&outbound(CONNECT_V4, None, TCP, "192.0.2.1", 445)),
        noise(NoiseReason::WithoutApp)
    );
}

#[test]
fn los_callouts_de_port_scan_son_ruido() {
    // En la capa de descartes del transporte de entrada (lo que se vio en este PC: respuestas
    // de servidores al 443 que llegan a puertos locales ya cerrados).
    let mut v4 = inbound(
        INBOUND_TRANSPORT_V4_DISCARD,
        None,
        TCP,
        ("192.168.1.10", 49_800),
        ("203.0.113.5", 443),
    );
    v4.kind = drop(INBOUND_TRANSPORT_V4_DISCARD, 1, Direction::Inbound).kind;
    assert_eq!(class(&v4), noise(NoiseReason::PortScan));
    let v6 = drop(INBOUND_TRANSPORT_V6_DISCARD, 2, Direction::Inbound);
    assert_eq!(class(&v6), noise(NoiseReason::PortScan));
    // Por su callout `…_SILENT_DROP`, aunque trajera programa.
    let mut by_callout = drop(INBOUND_TRANSPORT_V4, PORT_SCAN_FILTER, Direction::Inbound);
    by_callout.app_id = Some(FIREFOX.into());
    assert_eq!(class(&by_callout), noise(NoiseReason::PortScan));
}

#[test]
fn el_descubrimiento_de_la_red_local_que_entra_es_ruido_aunque_traiga_programa() {
    const UDP: u8 = 17;
    // SSDP al grupo multicast, a `svchost.exe` (el "Query User" del Firewall de Windows).
    let ssdp = inbound(
        RECV_ACCEPT_V4,
        Some(SVCHOST),
        UDP,
        ("239.255.255.250", 1900),
        ("192.168.1.1", 1900),
    );
    assert_eq!(class(&ssdp), noise(NoiseReason::LocalDiscovery));
    // La respuesta a una búsqueda SSDP: unicast, desde el puerto 1900.
    let ssdp_reply = inbound(
        RECV_ACCEPT_V4,
        Some(FIREFOX),
        UDP,
        ("192.168.1.10", 53_000),
        ("192.168.1.1", 1900),
    );
    assert_eq!(class(&ssdp_reply), noise(NoiseReason::LocalDiscovery));
    // mDNS en v6, NetBIOS al broadcast de la subred, LLMNR y WS-Discovery.
    for (local, port) in [
        ("ff02::fb", 5353),
        ("192.168.1.255", 137),
        ("192.168.1.255", 138),
        ("224.0.0.252", 5355),
        ("239.255.255.250", 3702),
    ] {
        let layer = if local.contains(':') {
            RECV_ACCEPT_V6
        } else {
            RECV_ACCEPT_V4
        };
        let remote = if local.contains(':') {
            "fe80::1"
        } else {
            "192.168.1.1"
        };
        let event = inbound(layer, Some(SVCHOST), UDP, (local, port), (remote, port));
        assert_eq!(
            class(&event),
            noise(NoiseReason::LocalDiscovery),
            "{local}:{port}"
        );
    }
    // Broadcast de entrada a cualquier puerto.
    let broadcast = inbound(
        RECV_ACCEPT_V4,
        Some(SERVER),
        UDP,
        ("255.255.255.255", 6_000),
        ("192.168.1.1", 6_000),
    );
    assert_eq!(class(&broadcast), noise(NoiseReason::LocalDiscovery));
}

#[test]
fn el_descubrimiento_solo_es_ruido_si_entra_y_por_udp() {
    const UDP: u8 = 17;
    // Un programa al que no le dejan *enviar* SSDP: de salida, importa.
    assert_eq!(
        class(&outbound(
            CONNECT_V4,
            Some(FIREFOX),
            UDP,
            "239.255.255.250",
            1900
        )),
        EventClass::Relevant
    );
    // TCP a un puerto que en UDP sería de descubrimiento: no lo es.
    let tcp = inbound(
        RECV_ACCEPT_V4,
        Some(SERVER),
        TCP,
        ("192.168.1.10", 5353),
        ("198.51.100.7", 61_000),
    );
    assert_eq!(class(&tcp), EventClass::Relevant);
}

#[test]
fn con_programa_en_otra_capa_es_ruido() {
    for layer_id in [FLOW_V4, CONNECT_V4_DISCARD, STREAM_V4] {
        assert_eq!(
            class(&outbound(layer_id, Some(FIREFOX), TCP, "192.0.2.1", 443)),
            noise(NoiseReason::OtherLayer),
            "capa {layer_id}"
        );
    }
}

/// Ante la duda, importa: con programa en una capa que la foto no conoce, se enseña.
#[test]
fn con_programa_en_una_capa_desconocida_importa() {
    assert_eq!(
        class(&outbound(
            MISSING_LAYER,
            Some(FIREFOX),
            TCP,
            "192.0.2.1",
            443
        )),
        EventClass::Relevant
    );
    // Sin programa sigue siendo ruido.
    let event = inbound(
        MISSING_LAYER,
        None,
        TCP,
        ("192.168.1.10", 49_800),
        ("203.0.113.5", 443),
    );
    assert_eq!(class(&event), noise(NoiseReason::InboundWithoutApp));
}

#[test]
fn lo_que_no_es_un_descarte_es_ruido_y_las_capacidades_importan_con_programa() {
    let mut other = outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", 443);
    other.kind = NetEventKind::Other(1);
    assert_eq!(class(&other), noise(NoiseReason::NotADrop));

    let mut capability = outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", 443);
    capability.kind = NetEventKind::CapabilityDrop {
        capability: 0,
        filter_id: 5,
        is_loopback: false,
    };
    assert_eq!(class(&capability), EventClass::Relevant);
    capability.app_id = None;
    assert_eq!(class(&capability), noise(NoiseReason::WithoutApp));
}

// --- Agrupación -------------------------------------------------------------------------------

fn at(mut event: NetEvent, seconds: i64) -> NetEvent {
    event.time = UtcTime::from_unix_seconds(seconds);
    event
}

#[test]
fn los_descartes_repetidos_se_agrupan_por_programa_filtro_y_destino() {
    let snapshot = snapshot();
    let base = outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", 443);
    let mut groups = DropGroups::new();
    assert_eq!(groups.add(at(base.clone(), 10), &snapshot), Grouped::New(0));
    // Otro puerto local y otra hora: el mismo grupo.
    let mut again = at(base.clone(), 30);
    again.local_port = Some(50_001);
    assert_eq!(groups.add(again, &snapshot), Grouped::Repeated(0));
    // Llega tarde uno más antiguo: cuenta, pero el último sigue siendo el de las 30.
    assert_eq!(
        groups.add(at(base.clone(), 5), &snapshot),
        Grouped::Repeated(0)
    );
    // La misma ruta con otras mayúsculas: el mismo programa.
    let mut upper = at(base.clone(), 20);
    upper.app_id = Some(FIREFOX.to_uppercase());
    assert_eq!(groups.add(upper, &snapshot), Grouped::Repeated(0));

    // Otro destino, otro filtro y otro programa: grupos nuevos.
    let mut other_port = at(base.clone(), 40);
    other_port.remote_port = Some(80);
    assert_eq!(groups.add(other_port, &snapshot), Grouped::New(1));
    let mut other_filter = at(base.clone(), 41);
    if let NetEventKind::ClassifyDrop { filter_id, .. } = &mut other_filter.kind {
        *filter_id = 12_345;
    }
    assert_eq!(groups.add(other_filter, &snapshot), Grouped::New(2));
    let mut other_app = at(base.clone(), 42);
    other_app.app_id = Some(SERVER.into());
    assert_eq!(groups.add(other_app, &snapshot), Grouped::New(3));
    // Otro protocolo al mismo puerto (QUIC): otro destino.
    let mut udp = at(base, 43);
    udp.ip_protocol = Some(17);
    assert_eq!(groups.add(udp, &snapshot), Grouped::New(4));

    let first = &groups.groups()[0];
    assert_eq!(first.count, 4);
    assert_eq!(first.first_seen, UtcTime::from_unix_seconds(5));
    assert_eq!(first.last_seen, UtcTime::from_unix_seconds(30));
    assert_eq!(first.latest.local_port, Some(50_001));
    assert_eq!(first.key.app_id.as_deref(), Some(FIREFOX));
    assert_eq!(first.key.filter_id, Some(BLOCK_FILTER));
    assert_eq!(
        first.key.destination,
        Destination {
            protocol: Some(TCP),
            addr: Some(ip("192.0.2.1")),
            port: Some(443),
        }
    );
    assert_eq!(groups.groups().len(), 5);
    assert_eq!(groups.dropped(), 0);
}

/// Auditoría de la fase 1, X-e45e7450ad: la clave del programa pasaba la ruta a minúsculas
/// Unicode, y los descartes de un programa en una carpeta con el signo Kelvin (U+212A), que el
/// kernel deja tal cual, se juntaban con los de la carpeta `keepass`, que es otro programa.
#[test]
fn regresion_el_signo_kelvin_no_junta_los_descartes_de_otro_programa() {
    let snapshot = snapshot();
    let keepass = r"\device\harddiskvolume3\keepass\x.exe";
    let kelvin = "\\device\\harddiskvolume3\\\u{212a}eepass\\x.exe";
    let mut groups = DropGroups::new();
    let event = |app: &str| outbound(CONNECT_V4, Some(app), TCP, "192.0.2.1", 443);
    assert_eq!(groups.add(event(keepass), &snapshot), Grouped::New(0));
    assert_eq!(groups.add(event(kelvin), &snapshot), Grouped::New(1));
    assert_eq!(groups.groups()[1].key.app_id.as_deref(), Some(kelvin));
}

/// De entrada, el destino es el extremo local: lo que llega de muchos sitios al mismo puerto
/// es un solo grupo.
#[test]
fn de_entrada_el_destino_es_el_puerto_local() {
    let events = ["198.51.100.1", "198.51.100.2", "203.0.113.9"].map(|remote| {
        inbound(
            RECV_ACCEPT_V4,
            Some(SERVER),
            TCP,
            ("192.168.1.10", 25_565),
            (remote, 61_000),
        )
    });
    let groups = group_events(events, &snapshot());
    assert_eq!(groups.groups().len(), 1);
    assert_eq!(groups.groups()[0].count, 3);
    assert_eq!(
        groups.groups()[0].key.destination.addr,
        Some(ip("192.168.1.10"))
    );
    assert_eq!(groups.groups()[0].key.destination.port, Some(25_565));
}

/// Lo que importa y el ruido van en grupos distintos, y se pueden pedir por separado.
#[test]
fn lo_que_importa_y_el_ruido_se_separan() {
    let port_scan = || {
        drop(
            INBOUND_TRANSPORT_V4_DISCARD,
            PORT_SCAN_FILTER,
            Direction::Inbound,
        )
    };
    let events = vec![
        port_scan(),
        outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", 443),
        port_scan(),
        port_scan(),
    ];
    let groups = group_events(events, &snapshot());
    let relevant: Vec<_> = groups.relevant().collect();
    let noise: Vec<_> = groups.noise().collect();
    assert_eq!(relevant.len(), 1);
    assert_eq!(relevant[0].key.app_id.as_deref(), Some(FIREFOX));
    assert_eq!(noise.len(), 1);
    assert_eq!(noise[0].count, 3);
    assert_eq!(noise[0].class(), EventClass::Noise(NoiseReason::PortScan));
}

/// La memoria no crece sin límite. Con la tabla llena, lo nuevo entra y sale el grupo visto
/// hace más tiempo; sus eventos se cuentan. Cambiado con la aprobación del usuario en la
/// revisión de seguridad del prompt 12: antes pedía rechazar lo nuevo, y eso dejaba que una
/// avalancha escondiera el descarte que importa.
#[test]
fn los_grupos_tienen_un_tope() {
    let snapshot = snapshot();
    let mut groups = DropGroups::new();
    let total = DropGroups::MAX_GROUPS + 3;
    let firefox_to = |port: usize, seconds: usize| {
        let port = u16::try_from(port).expect("cabe en un puerto");
        let seconds = i64::try_from(seconds).expect("cabe en un i64");
        at(
            outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", port),
            seconds,
        )
    };
    for i in 0..total {
        let grouped = groups.add(firefox_to(i, i), &snapshot);
        let expected = i.min(DropGroups::MAX_GROUPS - 1);
        assert_eq!(grouped, Grouped::New(expected), "evento {i}");
    }
    assert_eq!(groups.groups().len(), DropGroups::MAX_GROUPS);
    // Salieron los tres más antiguos (puertos 0, 1 y 2), con su evento cada uno.
    assert_eq!(groups.dropped(), 3);
    let ports: Vec<_> = groups
        .groups()
        .iter()
        .map(|g| g.key.destination.port)
        .collect();
    assert_eq!(ports.first(), Some(&Some(3)));
    assert_eq!(
        ports.last(),
        Some(&Some(u16::try_from(total - 1).expect("cabe en un puerto")))
    );
    // Los índices siguen bien tras sacar grupos: uno que sigue en la tabla se suma al suyo.
    assert_eq!(
        groups.add(firefox_to(3, total), &snapshot),
        Grouped::Repeated(0)
    );
    // El puerto 0 ya no tiene grupo: vuelve a entrar y sale el visto hace más tiempo (el 4,
    // porque el 3 se acaba de ver).
    assert_eq!(
        groups.add(firefox_to(0, total + 1), &snapshot),
        Grouped::New(DropGroups::MAX_GROUPS - 1)
    );
    assert_eq!(groups.dropped(), 4);
    assert_eq!(groups.groups()[0].key.destination.port, Some(3));
    assert_eq!(groups.groups()[1].key.destination.port, Some(5));
}

/// Con la tabla llena sale primero el ruido, y el ruido nunca echa a un grupo que importa.
#[test]
fn con_la_tabla_llena_sale_primero_el_ruido() {
    let snapshot = snapshot();
    let mut groups = DropGroups::new();
    // Un grupo de ruido, el más antiguo y luego visto de nuevo, y la tabla llena de lo que
    // importa.
    let noise = || {
        drop(
            INBOUND_TRANSPORT_V4_DISCARD,
            PORT_SCAN_FILTER,
            Direction::Inbound,
        )
    };
    assert_eq!(groups.add(at(noise(), 0), &snapshot), Grouped::New(0));
    for i in 1..DropGroups::MAX_GROUPS {
        let port = u16::try_from(i).expect("cabe en un puerto");
        let event = outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", port);
        groups.add(at(event, 10), &snapshot);
    }
    assert_eq!(groups.groups().len(), DropGroups::MAX_GROUPS);
    // Algo nuevo que importa echa al ruido, aunque el ruido se viera hace poco.
    groups.add(at(noise(), 50), &snapshot);
    let server = outbound(CONNECT_V4, Some(SERVER), TCP, "192.0.2.1", 443);
    assert!(matches!(
        groups.add(at(server, 60), &snapshot),
        Grouped::New(_)
    ));
    assert_eq!(groups.noise().count(), 0);
    assert_eq!(groups.dropped(), 2);
    // Ruido nuevo con la tabla llena de lo que importa: no entra y solo se cuenta.
    assert_eq!(groups.add(at(noise(), 70), &snapshot), Grouped::Dropped);
    assert_eq!(groups.relevant().count(), DropGroups::MAX_GROUPS);
    assert_eq!(groups.dropped(), 3);
}

/// Revisión de seguridad del prompt 12: un escaneo de puertos (ruido, un puerto local distinto
/// en cada descarte) no puede llenar la tabla y esconder un descarte que importa: el descarte de
/// Firefox que llega después tiene su grupo y se ve.
#[test]
fn un_escaneo_de_puertos_no_esconde_los_descartes_que_importan() {
    let snapshot = snapshot();
    let mut groups = DropGroups::new();
    for port in 1..=5000u16 {
        let scan = inbound(
            INBOUND_TRANSPORT_V4_DISCARD,
            None,
            TCP,
            ("192.168.1.10", port),
            ("192.168.1.66", 40_000),
        );
        groups.add(at(scan, i64::from(port)), &snapshot);
    }
    let firefox = at(
        outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", 443),
        6000,
    );
    assert!(
        matches!(groups.add(firefox, &snapshot), Grouped::New(_)),
        "el descarte de Firefox tiene que abrir su grupo"
    );
    let relevant: Vec<_> = groups.relevant().collect();
    assert_eq!(relevant.len(), 1);
    assert_eq!(relevant[0].key.app_id.as_deref(), Some(FIREFOX));
    // Los 5000 descartes del escaneo se cuentan todos.
    let noise: u64 = groups.noise().map(|g| g.count).sum();
    assert_eq!(noise, 5000);
}

#[test]
fn la_clase_se_serializa_legible() {
    assert_eq!(
        serde_json::to_string(&EventClass::Relevant).expect("serializa"),
        "\"relevant\""
    );
    assert_eq!(
        serde_json::to_string(&EventClass::Noise(NoiseReason::PortScan)).expect("serializa"),
        "{\"noise\":\"port_scan\"}"
    );
}

/// Los bytes de los textos que guarda la tabla, contados aquí sin mirar cómo los cuenta ella:
/// las claves del índice y de cada grupo, y el último evento de cada uno.
fn retained(groups: &DropGroups) -> usize {
    let text = |t: &Option<String>| t.as_ref().map_or(0, String::len);
    let index: usize = groups.index.keys().map(|k| text(&k.app_id)).sum();
    let stored: usize = groups
        .groups()
        .iter()
        .map(|g| {
            text(&g.key.app_id)
                + text(&g.latest.app_id)
                + text(&g.latest.user_sid)
                + text(&g.latest.package_sid)
        })
        .sum();
    index + stored
}

/// Auditoría de la fase 1, F-a1a1176ba8 (W5): un programa en una ruta muy larga que descarta
/// hacia miles de destinos no llena la memoria. La tabla tiene tope en bytes; los grupos que
/// salen se cuentan en `dropped`, y lo último que pasó siempre se ve. Se mide en bytes
/// retenidos, cada pocos eventos para cortar pronto si no hay tope.
#[test]
fn la_tabla_de_grupos_tiene_tope_en_bytes() {
    let snapshot = snapshot();
    let app = format!(
        r"\device\harddiskvolume3\{}\largo.exe",
        "x".repeat(16 * 1024)
    );
    let mut groups = DropGroups::new();
    let total = u16::try_from(DropGroups::MAX_GROUPS).expect("cabe en un puerto");
    for port in 0..total {
        let mut event = outbound(CONNECT_V4, Some(&app), TCP, "192.0.2.1", port);
        event.time = UtcTime::from_unix_seconds(1_797_613_014 + i64::from(port));
        assert!(matches!(groups.add(event, &snapshot), Grouped::New(_)));
        if port % 16 == 0 {
            let bytes = retained(&groups);
            assert!(
                bytes <= DropGroups::MAX_BYTES,
                "{bytes} bytes tras {port} destinos"
            );
        }
    }
    assert!(retained(&groups) <= DropGroups::MAX_BYTES);
    assert!(groups.groups().len() < DropGroups::MAX_GROUPS);
    // Lo que salió se cuenta, uno por grupo.
    let kept = u64::try_from(groups.groups().len()).expect("cabe");
    assert_eq!(groups.dropped() + kept, u64::from(total));
    // Lo último sigue en la tabla.
    let last = groups.groups().last().expect("hay grupos");
    assert_eq!(last.key.destination.port, Some(total - 1));
    // Con rutas normales, la tabla se llena de grupos como siempre.
    let mut normal = DropGroups::new();
    for port in 0..total {
        normal.add(
            outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", port),
            &snapshot,
        );
    }
    assert_eq!(normal.groups().len(), DropGroups::MAX_GROUPS);
    assert_eq!(normal.dropped(), 0);
}

// --- Filtros que ya no existen (caso G, prompt 20) --------------------------------------------

/// El mismo evento, descartado por otro filtro.
fn by(mut event: NetEvent, id: u64) -> NetEvent {
    if let NetEventKind::ClassifyDrop { filter_id, .. } = &mut event.kind {
        *filter_id = id;
    }
    event
}

fn firefox() -> NetEvent {
    outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", 443)
}

/// Un cortafuegos con sesiones dinámicas crea sus filtros cada vez que arranca: los descartes del
/// mismo programa y destino salían en un bloque por filtro.
#[test]
fn los_descartes_de_filtros_que_ya_no_existen_se_juntan() {
    let events = [
        at(by(firefox(), 1), 10),
        at(by(firefox(), 2), 20),
        at(by(firefox(), 2), 30),
        at(by(firefox(), 3), 40),
    ];
    let groups = group_events(events, &snapshot());
    assert_eq!(groups.groups().len(), 1);
    let group = &groups.groups()[0];
    assert_eq!(group.count, 4, "se suman las veces");
    assert_eq!(group.gone_filters, [1, 2, 3], "y se sabe cuántos filtros");
    assert!(!group.more_gone_filters);
    assert_eq!(group.first_seen, UtcTime::from_unix_seconds(10));
    assert_eq!(group.last_seen, UtcTime::from_unix_seconds(40));
    // Se explica el último.
    assert_eq!(group.latest, at(by(firefox(), 3), 40));
}

/// Dos filtros que siguen existiendo no se juntan, aunque se parezcan, ni entre ellos ni con los
/// que ya no existen.
#[test]
fn dos_filtros_que_siguen_existiendo_no_se_juntan() {
    const TWIN: u64 = BLOCK_FILTER + 1;
    let base = snapshot();
    let mut filters = base.filters().to_vec();
    filters.push(Filter {
        filter_id: TWIN,
        key: Key::Guid(Guid::from_u128(u128::from(TWIN))),
        ..base.filter_by_id(BLOCK_FILTER).expect("está").clone()
    });
    let snapshot = WfpSnapshot::new(SnapshotParts {
        providers: Vec::new(),
        sublayers: Vec::new(),
        layers: base.layers().to_vec(),
        filters,
    });
    let events = [BLOCK_FILTER, 1, TWIN, 2, BLOCK_FILTER].map(|id| by(firefox(), id));
    let groups = group_events(events, &snapshot);
    let seen: Vec<_> = groups
        .groups()
        .iter()
        .map(|g| (g.key.filter_id, g.count, g.gone_filters.clone()))
        .collect();
    assert_eq!(
        seen,
        [
            (Some(BLOCK_FILTER), 2, vec![]),
            (None, 2, vec![1, 2]),
            (Some(TWIN), 1, vec![]),
        ]
    );
}

/// Juntar no esconde nada: otro programa, otro destino, otra capa u otra dirección son otro
/// bloqueo. Con el filtro en la clave, la capa y la dirección iban con él.
#[test]
fn los_filtros_que_ya_no_existen_no_juntan_bloqueos_distintos() {
    let mut other_port = firefox();
    other_port.remote_port = Some(80);
    let mut udp = firefox();
    udp.ip_protocol = Some(17);
    // Abrir un puerto y conectar, con el mismo destino.
    let resource = |direction| {
        let mut event = firefox();
        event.kind = drop(RESOURCE_V4, 5, direction).kind;
        event
    };
    // Lo que entra al 443 de 192.0.2.1 y lo que sale hacia allí tienen el mismo destino.
    let entering = inbound(
        CONNECT_V4,
        Some(FIREFOX),
        TCP,
        ("192.0.2.1", 443),
        ("198.51.100.7", 61_000),
    );
    let events = [
        by(firefox(), 1),
        by(outbound(CONNECT_V4, Some(SERVER), TCP, "192.0.2.1", 443), 2),
        by(other_port, 3),
        by(udp, 4),
        resource(Direction::Outbound),
        by(entering, 6),
    ];
    let total = events.len();
    let groups = group_events(events, &snapshot());
    assert_eq!(groups.groups().len(), total);
    assert!(groups.groups().iter().all(|g| g.count == 1));
}

/// Solo es del caso G lo que explica un filtro desaparecido: el ruido y las capacidades de la
/// Store (caso H) se agrupan como siempre.
#[test]
fn el_ruido_y_las_capacidades_se_siguen_agrupando_por_filtro() {
    let scan = |id| drop(INBOUND_TRANSPORT_V4_DISCARD, id, Direction::Inbound);
    let capability = |id| {
        let mut event = firefox();
        event.kind = NetEventKind::CapabilityDrop {
            capability: 0,
            filter_id: id,
            is_loopback: false,
        };
        event
    };
    let groups = group_events(
        [scan(1), scan(2), capability(3), capability(4)],
        &snapshot(),
    );
    let ids: Vec<_> = groups.groups().iter().map(|g| g.key.filter_id).collect();
    assert_eq!(ids, [Some(1), Some(2), Some(3), Some(4)]);
    assert!(groups.groups().iter().all(|g| g.gone_filters.is_empty()));
}

/// Mientras se vigila, un filtro puede desaparecer después de abrir su grupo: sus descartes que
/// aún estaban en la cola siguen en él. Y si no se sabe si el filtro existe (la foto es anterior
/// al descarte), no se junta con nada.
#[test]
fn un_filtro_que_desaparece_despues_sigue_en_su_grupo() {
    let mut groups = DropGroups::new();
    let relevant = EventClass::Relevant;
    let mut add = |id, gone| groups.add_classified(by(firefox(), id), relevant, gone);
    assert_eq!(add(1, false), Grouped::New(0));
    assert_eq!(add(1, true), Grouped::Repeated(0));
    // Sin saberlo, cada filtro tiene su grupo.
    assert_eq!(add(2, false), Grouped::New(1));
    // Dos que ya no existen y que no se habían visto.
    assert_eq!(add(3, true), Grouped::New(2));
    assert_eq!(add(4, true), Grouped::Repeated(2));
    // El 3 no se había visto antes de desaparecer: si la foto siguiente sí lo tiene, es que
    // existe, y se explica aparte.
    assert_eq!(add(3, false), Grouped::New(3));
    let counts: Vec<_> = groups.groups().iter().map(|g| g.count).collect();
    assert_eq!(counts, [2, 1, 2, 1]);
}

#[test]
fn un_filtro_ya_no_existe_si_la_foto_no_lo_tiene() {
    let snapshot = snapshot();
    assert!(filter_is_gone(&by(firefox(), 1), &snapshot));
    assert!(!filter_is_gone(&firefox(), &snapshot));
    let mut other = firefox();
    other.kind = NetEventKind::Other(1);
    assert!(!filter_is_gone(&other, &snapshot));
}

/// La lista de filtros de un grupo tiene tope: a partir de él se cuentan los descartes y se sabe
/// que hubo más filtros.
#[test]
fn la_lista_de_filtros_que_ya_no_existen_tiene_tope() {
    let max = u64::try_from(DropGroups::MAX_GONE_FILTERS).expect("cabe");
    let snapshot = snapshot();
    let mut groups = DropGroups::new();
    for id in 1..=max {
        groups.add(by(firefox(), id), &snapshot);
    }
    // Llena, pero con todos: uno ya visto no es "más".
    groups.add(by(firefox(), 1), &snapshot);
    assert_eq!(
        groups.groups()[0].gone_filters.len(),
        DropGroups::MAX_GONE_FILTERS
    );
    assert!(!groups.groups()[0].more_gone_filters);
    for id in max + 1..=10 * max {
        groups.add(by(firefox(), id), &snapshot);
    }
    let group = &groups.groups()[0];
    assert_eq!(groups.groups().len(), 1);
    assert_eq!(group.count, 10 * max + 1);
    assert_eq!(group.gone_filters.len(), DropGroups::MAX_GONE_FILTERS);
    assert!(group.more_gone_filters);
}

/// Los filtros guardados cuentan en el tope de bytes de la tabla, también al sacar grupos (I33).
#[test]
fn los_filtros_que_ya_no_existen_cuentan_en_el_tope_de_bytes() {
    let snapshot = snapshot();
    let app = format!(
        r"\device\harddiskvolume3\{}\largo.exe",
        "x".repeat(16 * 1024)
    );
    let mut groups = DropGroups::new();
    for port in 0..600u16 {
        for id in 0..3 {
            let event = outbound(CONNECT_V4, Some(&app), TCP, "192.0.2.1", port);
            let id = 1 + u64::from(port) * 3 + id;
            groups.add(at(by(event, id), i64::from(port)), &snapshot);
        }
    }
    assert!(groups.dropped() > 0, "la tabla se llenó");
    let ids: usize = groups
        .groups()
        .iter()
        .map(|g| g.gone_filters.capacity() * size_of::<u64>())
        .sum();
    assert!(ids > 0);
    // Los textos, los filtros y lo fijo de cada grupo (él, su entrada del índice y su orden).
    let fixed = size_of::<DropGroup>() + size_of::<(DropKey, u64)>() + size_of::<u64>();
    let used = retained(&groups) + ids + fixed * groups.groups().len();
    assert!(used <= groups.bytes, "{used} > {}", groups.bytes);
    assert!(groups.bytes <= DropGroups::MAX_BYTES);
    // Lo que se cobra al entrar es lo que se devuelve al salir.
    let charged: usize = groups
        .groups()
        .iter()
        .map(|g| group_bytes(&g.key, &g.latest))
        .sum();
    assert_eq!(groups.bytes, charged);
    assert_eq!(groups.relevant_bytes, charged);
    let counted: u64 = groups.groups().iter().map(|g| g.count).sum();
    assert_eq!(counted + groups.dropped(), 1800);
}

/// D19: el mismo programa, bloqueado por el mismo filtro hacia el mismo sitio, a dos usuarios: ninguno
/// puede ver lo del otro, así que tampoco se cuentan juntos. El ruido sí se junta.
#[test]
fn los_descartes_de_dos_usuarios_no_se_juntan() {
    let by_user = |user: Option<&str>| NetEvent {
        user_sid: user.map(str::to_owned),
        ..firefox()
    };
    let users = [Some("S-1-5-21-1001"), Some("S-1-5-21-1002"), None];
    for gone in [false, true] {
        let mut groups = DropGroups::new();
        for user in users.into_iter().cycle().take(7) {
            groups.add_classified(by_user(user), EventClass::Relevant, gone);
        }
        let seen: Vec<_> = groups
            .groups()
            .iter()
            .map(|g| (g.latest.user_sid.as_deref(), g.count))
            .collect();
        assert_eq!(seen, [(users[0], 3), (users[1], 2), (users[2], 2)]);
        // Lo que ocupa el usuario en la clave también se cobra.
        let users_in_keys: usize = groups
            .groups()
            .iter()
            .filter_map(|g| g.latest.user_sid.as_ref())
            .map(|sid| 2 * sid.len())
            .sum();
        let fixed = size_of::<DropGroup>() + size_of::<(DropKey, u64)>() + size_of::<u64>();
        assert!(retained(&groups) + users_in_keys + 3 * fixed <= groups.bytes);
    }
    let noise = EventClass::Noise(NoiseReason::OtherLayer);
    let mut groups = DropGroups::new();
    for user in users {
        groups.add_classified(by_user(user), noise, false);
    }
    assert_eq!(groups.groups().len(), 1);
}

/// Un grupo se encuentra por su número aunque otros salgan de la tabla, y uno olvidado vuelve a ser nuevo.
#[test]
fn un_grupo_se_encuentra_por_su_numero_y_se_puede_olvidar() {
    let relevant = EventClass::Relevant;
    let to = |port| outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", port);
    let mut groups = DropGroups::with_limits(2, DropGroups::MAX_BYTES);
    groups.add_classified(at(to(1), 1), relevant, false);
    groups.add_classified(at(to(2), 2), relevant, false);
    let (first, second) = (groups.number(0), groups.number(1));
    let second = second.expect("está");
    assert!(groups.contains(&to(1), relevant) && !groups.contains(&to(3), relevant));

    // El tercero echa al primero.
    assert_eq!(
        groups.add_classified(at(to(3), 3), relevant, false),
        Grouped::New(1)
    );
    assert!(groups.by_number(first.expect("estaba")).is_none());
    assert!(!groups.contains(&to(1), relevant));
    let found = groups.by_number(second).expect("sigue");
    assert_eq!(found.key.destination.port, Some(2));

    groups.forget(second);
    groups.forget(second);
    assert!(groups.by_number(second).is_none());
    assert_eq!((groups.groups().len(), groups.dropped()), (1, 2));
    let again = groups.add_classified(at(to(2), 4), relevant, false);
    assert_eq!(again, Grouped::New(1));
    assert_ne!(groups.number(1), Some(second), "los números no se repiten");
}

#[test]
fn el_tope_de_bytes_de_la_tabla_se_puede_bajar() {
    let limit = 64 * 1024;
    let mut groups = DropGroups::with_limits(DropGroups::MAX_GROUPS, limit);
    for port in 0..1000 {
        let event = outbound(CONNECT_V4, Some(FIREFOX), TCP, "192.0.2.1", port);
        groups.add_classified(at(event, i64::from(port)), EventClass::Relevant, false);
    }
    assert!(groups.bytes <= limit && !groups.groups().is_empty());
    assert!(groups.dropped() > 0);
}

/// D28: solo avisan los bloqueos de salida. Escuchar es para recibir conexiones.
#[test]
fn son_de_entrada_los_que_vienen_de_fuera_y_los_de_escuchar() {
    let of = |direction: Option<Direction>, layer: Guid| {
        let event = drop(1, 1, Direction::Outbound);
        let probe = crate::cache::Unchecked(ProbeReason::NoNtPath);
        let mut diagnosis = explain_event(&snapshot(), &event, &probe);
        diagnosis.connection.as_mut().expect("hay").direction = direction;
        diagnosis.layer = Some(LayerSummary {
            layer_id: 1,
            key: Key::Guid(layer),
            name: String::new(),
            discard: false,
        });
        is_inbound_block(&diagnosis)
    };
    let connect = wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    let accept = wk::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6;
    let listen = wk::FWPM_LAYER_ALE_AUTH_LISTEN_V4;
    let bind = wk::FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4;
    assert!(of(Some(Direction::Inbound), connect));
    assert!(of(Some(Direction::Other(0)), accept));
    assert!(of(Some(Direction::Other(0)), listen));
    assert!(of(None, listen));
    assert!(!of(Some(Direction::Outbound), connect));
    // Abrir un puerto también hace falta para salir.
    assert!(!of(Some(Direction::Other(0)), bind));
    assert!(!of(None, connect));
}
