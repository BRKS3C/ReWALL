//! `rewall-diag` sobre el caso real: el fixture del 2026-12-18 con amwall instalado
//! (`tests/fixtures/wfp/2026-12-18-amwall/state.xml`).
//!
//! - **CA1** (`PLANS.md`, "Criterios de aceptación de la fase 1"): un `CLASSIFY_DROP` de
//!   `java.exe` por el filtro 90255 en `ALE_AUTH_CONNECT_V4`, con un sistema falso en el que ni
//!   el servicio ni la carpeta de amwall existen. Se compara con los golden
//!   `tests/golden/wfp/2026-12-18-amwall/java-evento.json` y `.txt`.
//! - Descartes reales del Firewall de Windows del mismo fixture: "Query User" (caso A) y el
//!   callout "Port scan" (caso E).

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use rewall_diag::{
    Action, BlockStrength, Case, Diagnosis, InstallState, OwnerCategory, RewallPosition,
    explain_event, render_json, render_text,
};
use rewall_model::{
    Direction, Guid, Key, NetEvent, NetEventKind, ProbeError, ServiceState, StartType, SystemProbe,
    UninstallEntry, UtcTime, WfpSnapshot, wellknown,
};

use crate::golden::assert_golden;

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/fixtures/wfp/2026-12-18-amwall/state.xml"
);

const AMWALL_PROVIDER: &str = "{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}";
const AMWALL_SUBLAYER: &str = "{af715b16-1777-40d4-a7ca-3ed388fa5201}";

/// `appId` inventado de `java.exe` (prompt 07).
const JAVA_NT: &str = r"\device\harddiskvolume2\program files\java\jdk-21\bin\java.exe";
const JAVA_DOS: &str = r"C:\Program Files\Java\jdk-21\bin\java.exe";

static SNAP: LazyLock<WfpSnapshot> =
    LazyLock::new(|| rewall_netsh::read_state_file(FIXTURE).expect("el fixture se lee"));

/// El PC después de desinstalar amwall: `\device\harddiskvolume2` es `C:`, existe `java.exe`
/// y no existe nada de amwall (ni su servicio ni su carpeta). El Firewall de Windows (`mpssvc`)
/// está en marcha.
struct AfterUninstall;

impl SystemProbe for AfterUninstall {
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        let path = path.to_string_lossy().to_lowercase();
        let java = JAVA_DOS.to_lowercase();
        Ok(java == path || java.starts_with(&format!("{path}\\")))
    }

    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        if nt_path.eq_ignore_ascii_case(JAVA_NT) {
            return Ok(Some(PathBuf::from(JAVA_DOS)));
        }
        Ok(nt_path
            .strip_prefix(r"\device\harddiskvolume2\")
            .map(|rest| PathBuf::from(format!(r"C:\{rest}"))))
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        Ok(if name.eq_ignore_ascii_case("mpssvc") {
            ServiceState::Present {
                start_type: StartType::Automatic,
                running: true,
            }
        } else {
            ServiceState::Missing
        })
    }

    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        Ok(Vec::new())
    }
}

fn layer_id(layer: Guid) -> u16 {
    SNAP.layer(&Key::Guid(layer))
        .expect("la capa está en el fixture")
        .layer_id
}

fn event(filter_id: u64, layer: Guid, direction: Direction) -> NetEvent {
    NetEvent {
        // La hora del fixture (`timeStamp`).
        time: UtcTime::from_unix_seconds(1_797_613_014),
        kind: NetEventKind::ClassifyDrop {
            filter_id,
            layer_id: layer_id(layer),
            direction,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        },
        ip_protocol: Some(6),
        local_addr: None,
        remote_addr: Some("192.0.2.1".parse().expect("IP válida")),
        local_port: None,
        remote_port: Some(443),
        app_id: Some(JAVA_NT.into()),
        user_sid: None,
        package_sid: None,
    }
}

fn java_event() -> NetEvent {
    event(
        90255,
        wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Direction::Outbound,
    )
}

fn diagnose(event: &NetEvent) -> Diagnosis {
    explain_event(&SNAP, event, &AfterUninstall)
}

fn key(text: &str) -> Key {
    Key::Guid(text.parse::<Guid>().expect("GUID válido"))
}

#[test]
fn ca1_el_evento_de_java_se_explica_como_resto_de_amwall() {
    let d = diagnose(&java_event());

    // El programa.
    assert_eq!(d.program.exe_name.as_deref(), Some("java.exe"));
    assert_eq!(d.program.path.as_deref(), Some(JAVA_DOS));

    // Paso 1: la capa.
    let layer = d.layer.as_ref().expect("capa");
    assert_eq!(layer.key, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
    assert_eq!(layer.name, "ALE_AUTH_CONNECT_V4");

    // Paso 2: el filtro `amwall default-catch-all`.
    let filter = d.filter.as_ref().expect("filtro");
    assert_eq!(filter.filter_id, 90255);
    assert_eq!(filter.name, "amwall default-catch-all");
    assert_eq!(filter.action, "FWP_ACTION_BLOCK");
    assert!(filter.persistent);

    // Paso 3: la subcapa de peso 0xFFFE, por encima de todas las de Windows.
    let sublayer = d.sublayer.as_ref().expect("subcapa");
    assert_eq!(sublayer.key, key(AMWALL_SUBLAYER));
    assert_eq!(sublayer.name, "amwall sublayer");
    assert_eq!(sublayer.weight, 0xFFFE);
    let arb = d.arbitration.as_ref().expect("arbitraje");
    let top_windows = arb.top_windows.as_ref().expect("subcapa de Windows");
    assert_eq!(top_windows.weight, 0xC000);
    assert!(arb.heavier.is_empty());
    assert_eq!(arb.rewall, RewallPosition::Above);

    // Paso 4: el proveedor amwall, sin `serviceName`.
    let provider = d.provider.as_ref().expect("proveedor");
    assert_eq!(provider.key, key(AMWALL_PROVIDER));
    assert_eq!(provider.name, "amwall");
    assert_eq!(provider.service_name, None);

    // Paso 5: bloqueo duro.
    assert_eq!(d.strength, Some(BlockStrength::Hard));

    // Pasos 6 y 7: el dueño, "no instalado".
    let owner = d.owner.as_ref().expect("dueño");
    assert_eq!(owner.category, OwnerCategory::ThirdParty);
    assert_eq!(owner.state, InstallState::NotInstalled);

    // Caso D y la acción de borrar sus 472 filtros, su subcapa y su proveedor.
    assert_eq!(d.case, Some(Case::Orphan));
    assert_eq!(
        d.actions.first(),
        Some(&Action::DeleteProviderObjects {
            provider_key: key(AMWALL_PROVIDER),
            provider_name: "amwall".into(),
            filters: 472,
            sublayers: 1,
        })
    );

    let json = render_json(&d).expect("el diagnóstico se serializa");
    assert_golden(
        "wfp/2026-12-18-amwall/java-evento.json",
        &format!("{json}\n"),
    );
    assert_golden("wfp/2026-12-18-amwall/java-evento.txt", &render_text(&d));
}

#[test]
fn query_user_del_firewall_de_windows_es_el_caso_a() {
    // "Query User", bloqueo de entrada del Firewall de Windows en ALE_AUTH_RECV_ACCEPT_V4.
    let d = diagnose(&event(
        93202,
        wellknown::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Direction::Inbound,
    ));
    assert_eq!(d.filter.as_ref().expect("filtro").name, "Query User");
    assert_eq!(d.case, Some(Case::WindowsFirewall));
    let owner = d.owner.as_ref().expect("dueño");
    assert_eq!(owner.category, OwnerCategory::WindowsFirewall);
    assert_eq!(owner.state, InstallState::Installed);
    assert!(d.actions.iter().any(
        |a| matches!(a, Action::ChangeFirewallRule { rule_name } if rule_name == "Query User")
    ));
    assert!(render_text(&d).starts_with("java.exe no puede recibir conexiones."));
}

#[test]
fn el_callout_port_scan_del_firewall_de_windows_es_el_caso_e() {
    let d = diagnose(&event(
        93678,
        wellknown::FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
        Direction::Inbound,
    ));
    let filter = d.filter.as_ref().expect("filtro");
    assert!(filter.name.contains("Port scan"), "{}", filter.name);
    assert_eq!(d.strength, Some(BlockStrength::Callout));
    assert_eq!(d.case, Some(Case::Callout));
    assert_eq!(
        d.owner.as_ref().expect("dueño").category,
        OwnerCategory::WindowsFirewall
    );
    assert!(d.actions.is_empty());
    assert!(d.layer.as_ref().expect("capa").discard);
}
