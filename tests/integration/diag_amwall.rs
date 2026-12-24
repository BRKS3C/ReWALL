//! `rewall-diag` sobre el caso real: el fixture del 2026-12-18 con amwall instalado
//! (`tests/fixtures/wfp/2026-12-18-amwall/state.xml`).
//!
//! - **CA1** (`PLANS.md`, "Criterios de aceptación de la fase 1"): un `CLASSIFY_DROP` de
//!   `java.exe` por el filtro 90255 en `ALE_AUTH_CONNECT_V4`, con un sistema falso en el que ni
//!   el servicio ni la carpeta de amwall existen. Se compara con los golden
//!   `tests/golden/wfp/2026-12-18-amwall/java-evento.json` y `.txt`.
//! - **CA2**: `java.exe` sin evento, con el simulador, llega a la misma conclusión que CA1
//!   (golden `java-estatico`).
//! - **CA3**: `curl.exe` sin evento está permitido por su «Allow curl.exe», de más peso que el
//!   catch-all (golden `curl-estatico`).
//! - **CA6** (parte estática): explicar un programa sobre el fixture tarda menos de 1 s.
//! - Los tres, también **en inglés** (R42): golden `.en.txt`.
//! - Descartes reales del Firewall de Windows del mismo fixture: "Query User" (caso A) y el
//!   callout "Port scan" (caso E).

use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use rewall_diag::{
    Action, BlockStrength, Case, Diagnosis, IdentityStatus, InstallState, OwnerCategory, Query,
    RewallPosition, Verdict, explain_event, explain_program, render_json, render_text,
};
use rewall_model::{
    Direction, Guid, Key, KnownFolder, Lang, NetEvent, NetEventKind, ProbeError, ProgramIdentity,
    ServiceState, Signature, SignatureSource, StartType, SystemProbe, UninstallEntry, UtcTime,
    VersionInfo, WfpSnapshot, wellknown,
};

use crate::golden::assert_golden;

pub(crate) const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/fixtures/wfp/2026-12-18-amwall/state.xml"
);

const AMWALL_PROVIDER: &str = "{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}";
const AMWALL_SUBLAYER: &str = "{af715b16-1777-40d4-a7ca-3ed388fa5201}";

/// `appId` inventado de `java.exe` (prompt 07).
pub(crate) const JAVA_NT: &str = r"\device\harddiskvolume2\program files\java\jdk-21\bin\java.exe";
pub(crate) const JAVA_DOS: &str = r"C:\Program Files\Java\jdk-21\bin\java.exe";

pub(crate) static SNAP: LazyLock<WfpSnapshot> =
    LazyLock::new(|| rewall_netsh::read_state_file(FIXTURE).expect("el fixture se lee"));

/// `curl.exe` de Windows, con sus mayúsculas reales.
pub(crate) const CURL_DOS: &str = r"C:\Windows\System32\curl.exe";

/// Lo que existe en el PC falso, con sus mayúsculas reales.
const EXISTING: [&str; 2] = [JAVA_DOS, CURL_DOS];

/// Identidad fija de `java.exe`: la del JDK 21 de Oracle, firmado por Oracle America, Inc.
fn java_identity() -> ProgramIdentity {
    ProgramIdentity {
        version: Some(VersionInfo {
            description: Some("Java(TM) Platform SE binary".into()),
            product: Some("Java(TM) Platform SE 21.0.5".into()),
            company: Some("Oracle Corporation".into()),
            version: Some("21.0.5.0".into()),
        }),
        signature: Signature::Valid {
            signer: Some("Oracle America, Inc.".into()),
            source: SignatureSource::Embedded,
        },
    }
}

/// Identidad fija de `curl.exe` de Windows: la de este PC el 2026-12-19 (`LiveProbe`).
fn curl_identity() -> ProgramIdentity {
    ProgramIdentity {
        version: Some(VersionInfo {
            description: Some("The curl executable".into()),
            product: Some("The curl executable".into()),
            company: Some("curl, https://curl.se/".into()),
            version: Some("8.22.0.0".into()),
        }),
        signature: Signature::Valid {
            signer: Some("Microsoft 3rd Party Application Component".into()),
            source: SignatureSource::Embedded,
        },
    }
}

/// El PC después de desinstalar amwall: `\device\harddiskvolume2` es `C:`, existen `java.exe` y
/// `curl.exe` (con una identidad fija) y no existe nada de amwall (ni su servicio ni su
/// carpeta). El Firewall de Windows (`mpssvc`) está en marcha.
pub(crate) struct AfterUninstall;

impl SystemProbe for AfterUninstall {
    fn file_stamp(
        &self,
        _: &std::path::Path,
    ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
        Ok(None)
    }
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        let path = path.to_string_lossy().to_lowercase();
        Ok(EXISTING.iter().any(|file| {
            let file = file.to_lowercase();
            file == path || file.starts_with(&format!("{path}\\"))
        }))
    }

    /// Como `LiveProbe`: la letra de `C:` y, si el archivo existe, sus mayúsculas reales.
    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        let Some(rest) = nt_path.strip_prefix(r"\device\harddiskvolume2\") else {
            return Ok(None);
        };
        let dos = format!(r"C:\{rest}");
        let real = EXISTING.iter().find(|file| file.eq_ignore_ascii_case(&dos));
        Ok(Some(PathBuf::from(
            real.map_or(dos, |file| (*file).to_owned()),
        )))
    }

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        let path = path.to_string_lossy();
        Ok(if path.eq_ignore_ascii_case(JAVA_DOS) {
            Some(java_identity())
        } else if path.eq_ignore_ascii_case(CURL_DOS) {
            Some(curl_identity())
        } else {
            None
        })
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

    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        Ok(Some(PathBuf::from(match folder {
            KnownFolder::ProgramFiles => r"C:\Program Files",
            KnownFolder::ProgramFilesX86 => r"C:\Program Files (x86)",
        })))
    }
}

fn layer_id(layer: Guid) -> u16 {
    SNAP.layer(&Key::Guid(layer))
        .expect("la capa está en el fixture")
        .layer_id
}

pub(crate) fn event(filter_id: u64, layer: Guid, direction: Direction) -> NetEvent {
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

    // El programa, con su identidad (R03, prompt 10).
    assert_eq!(d.program.exe_name.as_deref(), Some("java.exe"));
    assert_eq!(d.program.path.as_deref(), Some(JAVA_DOS));
    assert_eq!(
        d.program.name.as_deref(),
        Some("Java(TM) Platform SE binary")
    );
    assert_eq!(
        d.program.identity,
        Some(IdentityStatus::Known(java_identity()))
    );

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

    // Paso 9: en ALE_AUTH_CONNECT_V4, la subcapa de amwall tiene 45 permisos con más peso que el
    // catch-all para otros programas (43 «Allow <programa>.exe», «KMS service» y «Security
    // policy», contados a mano en el fixture), y ninguno para java.exe.
    let others = d.others.as_ref().expect("por qué otros sí");
    assert_eq!(others.permits, 45);
    assert_eq!(others.programs, 45);
    assert_eq!(others.own, 0);
    let text = flat(&render_text(&d, Lang::Es));
    assert!(text.contains("para otros 45 programas"), "{text}");
    assert!(text.contains("Ninguno es para java.exe."), "{text}");

    let json = render_json(&d, Lang::Es).expect("el diagnóstico se serializa");
    assert_golden(
        "wfp/2026-12-18-amwall/java-evento.json",
        &format!("{json}\n"),
    );
    assert_golden(
        "wfp/2026-12-18-amwall/java-evento.txt",
        &render_text(&d, Lang::Es),
    );
    assert_in_english(&d, "java-evento");
}

/// El mismo diagnóstico, en inglés (R42, D9; prompt 18): el texto es el de su golden, escrito a
/// mano a partir del español, y el JSON es el del golden en español salvo las notas, que son la
/// única frase que lleva en este caso.
fn assert_in_english(d: &Diagnosis, name: &str) {
    assert_golden(
        &format!("wfp/2026-12-18-amwall/{name}.en.txt"),
        &render_text(d, Lang::En),
    );
    let json = render_json(d, Lang::En).expect("el diagnóstico se serializa");
    let mut english: serde_json::Value = serde_json::from_str(&json).expect("es JSON");
    let spanish = crate::golden::path(&format!("wfp/2026-12-18-amwall/{name}.json"));
    let spanish = std::fs::read_to_string(spanish).expect("se lee el golden");
    let mut spanish: serde_json::Value = serde_json::from_str(&spanish).expect("es JSON");
    let notes = english["notes"].take();
    assert_eq!(
        notes.as_array().map(Vec::len),
        spanish["notes"].take().as_array().map(Vec::len)
    );
    assert_eq!(english, spanish);
    // Las notas del JSON son las del texto.
    let text = flat(&render_text(d, Lang::En));
    for note in notes.as_array().into_iter().flatten() {
        let note = note.as_str().expect("una nota es texto");
        assert!(text.contains(note), "{note}\n{text}");
    }
}

/// El texto en una sola línea: las frases se pueden partir en cualquier espacio.
fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) const CURL_NT: &str = r"\device\harddiskvolume2\windows\system32\curl.exe";
const GIT_CURL_NT: &str = r"\device\harddiskvolume2\program files\git\ucrt64\bin\curl.exe";

fn explain(app_id: &str) -> Diagnosis {
    explain_program(&SNAP, &Query::outbound_tcp(app_id), &AfterUninstall)
}

fn layer_verdict(d: &Diagnosis, layer: Guid) -> (Verdict, Option<u64>) {
    let sim = d
        .simulation
        .iter()
        .find(|s| s.layer == layer)
        .expect("la capa se simula");
    (sim.verdict, sim.decided_by.as_ref().map(|f| f.filter_id))
}

#[test]
fn ca2_java_sin_evento_llega_a_la_misma_conclusion_que_ca1() {
    let d = explain(JAVA_NT);
    let event = diagnose(&java_event());

    // Bloqueado en v4 y en v6 por los catch-all de amwall (90255 y 90256).
    assert_eq!(d.verdict, Verdict::Blocked);
    assert_eq!(d.simulation.len(), 2);
    assert_eq!(
        layer_verdict(&d, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        (Verdict::Blocked, Some(90255))
    );
    assert_eq!(
        layer_verdict(&d, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        (Verdict::Blocked, Some(90256))
    );

    // La misma conclusión que con el evento: filtro, subcapa de peso 0xFFFE por encima de las de
    // Windows, proveedor sin servicio, bloqueo duro, dueño no instalado, caso D, las mismas
    // acciones (borrar sus 472 filtros, su subcapa y su proveedor) y "por qué otros sí".
    assert_eq!(d.filter_id, Some(90255));
    let filter = d.filter.as_ref().expect("filtro");
    assert_eq!(filter.name, "amwall default-catch-all");
    assert_eq!(d.layer, event.layer);
    assert_eq!(d.filter, event.filter);
    assert_eq!(d.sublayer, event.sublayer);
    assert_eq!(d.sublayer.as_ref().expect("subcapa").weight, 0xFFFE);
    assert_eq!(d.provider, event.provider);
    assert_eq!(d.provider.as_ref().expect("proveedor").service_name, None);
    assert_eq!(d.strength, Some(BlockStrength::Hard));
    assert_eq!(d.arbitration, event.arbitration);
    assert_eq!(d.owner, event.owner);
    assert_eq!(
        d.owner.as_ref().expect("dueño").state,
        InstallState::NotInstalled
    );
    assert_eq!(d.case, Some(Case::Orphan));
    assert_eq!(d.actions, event.actions);
    assert_eq!(
        d.actions.first(),
        Some(&Action::DeleteProviderObjects {
            provider_key: key(AMWALL_PROVIDER),
            provider_name: "amwall".into(),
            filters: 472,
            sublayers: 1,
        })
    );
    assert_eq!(d.others, event.others);

    let json = render_json(&d, Lang::Es).expect("el diagnóstico se serializa");
    assert_golden(
        "wfp/2026-12-18-amwall/java-estatico.json",
        &format!("{json}\n"),
    );
    assert_golden(
        "wfp/2026-12-18-amwall/java-estatico.txt",
        &render_text(&d, Lang::Es),
    );
    assert_in_english(&d, "java-estatico");
}

#[test]
fn ca3_curl_sin_evento_lo_permite_allow_curl_con_mas_peso_que_el_catch_all() {
    let d = explain(CURL_NT);
    assert_eq!(d.verdict, Verdict::Permitted);

    // En v4 decide el 90173 («Allow curl.exe» de system32), en la subcapa de amwall.
    let v4 = d
        .simulation
        .iter()
        .find(|s| s.layer == wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4)
        .expect("ALE_AUTH_CONNECT_V4");
    assert_eq!(v4.verdict, Verdict::Permitted);
    let by = v4.decided_by.as_ref().expect("filtro que permite");
    assert_eq!(by.filter_id, 90173);
    assert_eq!(by.name, "Allow curl.exe");
    assert_eq!(by.sublayer_weight, Some(0xFFFE));
    // De más peso que el catch-all, en la misma subcapa: el catch-all coincidía y pierde.
    let allow = SNAP.filter_by_id(90173).expect("90173");
    let catch_all = SNAP.filter_by_id(90255).expect("90255");
    assert_eq!(allow.sublayer_key, catch_all.sublayer_key);
    assert!(allow.effective_weight > catch_all.effective_weight);
    assert!(v4.overridden.iter().any(|f| f.filter_id == 90255));
    // En v6, también un «Allow curl.exe».
    let v6 = d
        .simulation
        .iter()
        .find(|s| s.layer == wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V6)
        .expect("ALE_AUTH_CONNECT_V6");
    assert_eq!(v6.verdict, Verdict::Permitted);
    assert_eq!(
        v6.decided_by.as_ref().map(|f| f.name.as_str()),
        Some("Allow curl.exe")
    );

    // El diagnóstico cita ese filtro y no propone nada.
    assert_eq!(d.filter_id, Some(90173));
    assert_eq!(d.provider.as_ref().expect("proveedor").name, "amwall");
    assert_eq!(d.case, None);
    assert!(d.actions.is_empty());
    let text = flat(&render_text(&d, Lang::Es));
    // El titular, con el nombre legible de su recurso de versión (prompt 10).
    assert!(
        text.starts_with("The curl executable (curl.exe) tiene internet."),
        "{text}"
    );
    assert!(
        text.contains("«Allow curl.exe» pesa más que «amwall default-catch-all»"),
        "{text}"
    );

    let json = render_json(&d, Lang::Es).expect("el diagnóstico se serializa");
    assert_golden(
        "wfp/2026-12-18-amwall/curl-estatico.json",
        &format!("{json}\n"),
    );
    assert_golden(
        "wfp/2026-12-18-amwall/curl-estatico.txt",
        &render_text(&d, Lang::Es),
    );
    assert_in_english(&d, "curl-estatico");
}

#[test]
fn el_curl_de_git_tambien_tiene_su_permiso() {
    let d = explain(GIT_CURL_NT);
    assert_eq!(d.verdict, Verdict::Permitted);
    assert_eq!(
        layer_verdict(&d, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        (Verdict::Permitted, Some(90197))
    );
}

#[test]
fn ca6_explicar_un_programa_sobre_el_fixture_tarda_menos_de_un_segundo() {
    // Sin contar la lectura del XML, que es aparte (prompt 06).
    LazyLock::force(&SNAP);
    for app_id in [JAVA_NT, CURL_NT] {
        let start = Instant::now();
        let d = explain(app_id);
        let elapsed = start.elapsed();
        assert_ne!(d.verdict, Verdict::Unknown);
        assert!(elapsed < Duration::from_secs(1), "{app_id}: {elapsed:?}");
    }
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
    assert!(
        render_text(&d, Lang::Es)
            .starts_with("Java(TM) Platform SE binary (java.exe) no puede recibir conexiones.")
    );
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
