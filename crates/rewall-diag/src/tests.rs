//! Tests unitarios del diagnóstico de un evento, con fotos pequeñas construidas en código. Lo
//! que esperan sale de `PLANS.md` ("Pasos para explicar un evento" y "Casos y lo que ReWALL dice
//! y ofrece") y de `SKILLS.md` ("Permitir y bloquear, blandos y duros; vetos" y "Desbloquear:
//! qué puede hacer ReWALL"), no del código.

use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use rewall_model::flags::filter::{CLEAR_ACTION_RIGHT, PERSISTENT};
use rewall_model::identity::{REWALL_PROVIDER, REWALL_SUBLAYER, REWALL_SUBLAYER_WEIGHT};
use rewall_model::{
    ActionType, Condition, ConditionValue, Direction, Filter, FilterAction, Flags, Guid, Key,
    KnownFolder, Lang, LayerInfo, MatchType, NetEvent, NetEventKind, ProbeError, ProbeReason,
    ProbeSubject, ProgramIdentity, Provider, RequestedWeight, ServiceState, Signature,
    SignatureSource, SnapshotParts, StartType, SubLayer, SystemProbe, UninstallEntry, UtcTime,
    VersionInfo, WfpSnapshot, wellknown as wk,
};

use crate::explain::position;
use crate::owner::MAX_OWN_PROGRAMS;

/// El dueño completo del prompt 09: tabla de proveedores conocidos y pruebas.
mod dueno;
/// La identidad del programa del prompt 10: nombre legible, editor y firma.
mod identidad;
/// Los dos idiomas (prompt 18).
mod idiomas;
/// Una regla que no casa solo por las mayúsculas de su ruta (prompt 20, D14).
mod letras;
/// Lo que se imprime (prompt 13): textos limpios, detalles y `rewall status`.
mod salida;
use crate::{
    Action, BlockStrength, Case, Diagnosis, Evidence, InstallState, OwnerCategory, OwnerName,
    Query, RewallPosition, Verdict, explain_event, explain_program, render_json, render_text,
};

// ---------------------------------------------------------------------------------------------
// Sonda falsa
// ---------------------------------------------------------------------------------------------

/// Un sistema de mentira: un disco con archivos (con sus mayúsculas reales), unos servicios y
/// el volumen `\device\harddiskvolume2` montado en `C:`. Los archivos sin identidad propia
/// (`identities`) no tienen recurso de versión ni firma.
#[derive(Default)]
struct FakeProbe {
    files: Vec<&'static str>,
    services: HashMap<&'static str, ServiceState>,
    /// Si es `true`, preguntar por un servicio falla (acceso denegado).
    services_fail: bool,
    /// Cuántas veces se ha preguntado por un archivo.
    file_checks: Cell<usize>,
    /// "Programas instalados".
    uninstall: Vec<UninstallEntry>,
    /// Si es `true`, leer "Programas instalados" falla.
    uninstall_fail: bool,
    /// Si es `true`, preguntar por una carpeta del sistema falla.
    folders_fail: bool,
    /// Si es `true`, traducir una ruta NT falla (como el `LiveProbe` del prompt 09).
    paths_fail: bool,
    /// Cuántas veces se ha leído "Programas instalados".
    uninstall_reads: Cell<usize>,
    /// Identidad (versión y firma) de algunos archivos, por su ruta normal.
    identities: Vec<(&'static str, ProgramIdentity)>,
    /// Si es `true`, preguntar por la identidad de un programa falla.
    identity_fail: bool,
}

const VOLUME: &str = r"\device\harddiskvolume2\";

impl FakeProbe {
    fn with_files(files: &[&'static str]) -> Self {
        Self {
            files: files.to_vec(),
            ..Self::default()
        }
    }

    fn with_service(mut self, name: &'static str, running: bool) -> Self {
        self.services.insert(
            name,
            ServiceState::Present {
                start_type: StartType::Automatic,
                running,
            },
        );
        self
    }
}

impl SystemProbe for FakeProbe {
    fn file_stamp(
        &self,
        _: &std::path::Path,
    ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
        Ok(None)
    }
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        self.file_checks.set(self.file_checks.get() + 1);
        let path = path.to_string_lossy().to_lowercase();
        Ok(self.files.iter().any(|f| {
            let f = f.to_lowercase();
            f == path || f.starts_with(&format!("{path}\\"))
        }))
    }

    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        if self.paths_fail {
            return Err(ProbeError {
                what: ProbeSubject::AnyDosPath,
                reason: ProbeReason::windows_message("no se pueden leer las unidades"),
            });
        }
        let Some(rest) = nt_path.strip_prefix(VOLUME) else {
            return Ok(None);
        };
        let dos = format!(r"C:\{rest}");
        let real = self.files.iter().find(|f| f.eq_ignore_ascii_case(&dos));
        Ok(Some(PathBuf::from(real.map_or(dos, |f| (*f).to_owned()))))
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        if self.services_fail {
            return Err(ProbeError {
                what: ProbeSubject::Service { name: name.into() },
                reason: denied(),
            });
        }
        Ok(self
            .services
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map_or(ServiceState::Missing, |(_, s)| *s))
    }

    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        self.uninstall_reads.set(self.uninstall_reads.get() + 1);
        if self.uninstall_fail {
            return Err(ProbeError {
                what: ProbeSubject::InstalledPrograms,
                reason: denied(),
            });
        }
        Ok(self.uninstall.clone())
    }

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        if self.identity_fail {
            return Err(ProbeError {
                what: ProbeSubject::AnyIdentity,
                reason: denied(),
            });
        }
        let path = path.to_string_lossy();
        if let Some((_, identity)) = self
            .identities
            .iter()
            .find(|(p, _)| p.eq_ignore_ascii_case(&path))
        {
            return Ok(Some(identity.clone()));
        }
        let exists = self.files.iter().any(|f| f.eq_ignore_ascii_case(&path));
        Ok(exists.then_some(ProgramIdentity {
            version: None,
            signature: Signature::Unsigned {
                catalog_checked: true,
            },
        }))
    }

    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        if self.folders_fail {
            return Err(ProbeError {
                what: ProbeSubject::AnyFolder,
                reason: denied(),
            });
        }
        Ok(Some(PathBuf::from(match folder {
            KnownFolder::ProgramFiles => r"C:\Program Files",
            KnownFolder::ProgramFilesX86 => r"C:\Program Files (x86)",
        })))
    }
}

// ---------------------------------------------------------------------------------------------
// Fotos pequeñas
// ---------------------------------------------------------------------------------------------

const CONNECT_V4_ID: u16 = 48;
const JAVA: &str = r"\device\harddiskvolume2\program files\java\jdk-21\bin\java.exe";
const JAVA_DOS: &str = r"C:\Program Files\Java\jdk-21\bin\java.exe";

const OTHER_PROVIDER: Guid = Guid::from_u128(0x0d1a6000_0000_4000_8000_000000000001);
const OTHER_SUBLAYER: Guid = Guid::from_u128(0x0d1a6000_0000_4000_8000_000000000002);
const CALLOUT: Guid = Guid::from_u128(0x0d1a6000_0000_4000_8000_000000000003);

fn provider(key: Guid, name: &str, service: Option<&str>) -> Provider {
    Provider {
        key: Key::Guid(key),
        name: name.into(),
        description: format!("Proveedor {name}"),
        flags: Flags::new(rewall_model::flags::provider::PERSISTENT),
        service_name: service.map(str::to_owned),
    }
}

fn sublayer(key: Guid, name: &str, weight: u16, provider: Option<Guid>) -> SubLayer {
    SubLayer {
        key: Key::Guid(key),
        name: name.into(),
        description: String::new(),
        flags: Flags::default(),
        provider_key: provider.map(Key::Guid),
        weight,
    }
}

fn utf16z(text: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes.extend_from_slice(&[0, 0]);
    bytes
}

fn app_id(path: &str) -> Condition {
    Condition {
        field: Key::Guid(wk::FWPM_CONDITION_ALE_APP_ID),
        match_type: MatchType::Equal,
        value: ConditionValue::Blob(utf16z(path)),
    }
}

/// Un filtro en `ALE_AUTH_CONNECT_V4`.
fn filter(
    id: u64,
    name: &str,
    action: ActionType,
    sublayer: Guid,
    provider: Option<Guid>,
) -> Filter {
    Filter {
        filter_id: id,
        key: Key::Guid(Guid::from_u128(
            0x0f00_0000_0000_4000_8000_0000_0000_0000 | u128::from(id),
        )),
        name: name.into(),
        description: String::new(),
        flags: Flags::new(PERSISTENT | CLEAR_ACTION_RIGHT),
        provider_key: provider.map(Key::Guid),
        layer_key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        sublayer_key: Key::Guid(sublayer),
        weight: RequestedWeight::Range(8),
        effective_weight: 0x8000_0000_0000_0000,
        action: FilterAction::new(action),
        conditions: Vec::new(),
    }
}

fn connect_v4() -> LayerInfo {
    LayerInfo {
        key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        layer_id: CONNECT_V4_ID,
        name: "ALE Connect v4 Layer".into(),
    }
}

/// Una foto con la subcapa del Firewall de Windows (peso 2) y lo que se le pase.
fn snapshot(
    providers: Vec<Provider>,
    sublayers: Vec<SubLayer>,
    filters: Vec<Filter>,
) -> WfpSnapshot {
    let mut all_providers = vec![provider(
        wk::FWPM_PROVIDER_MPSSVC_WF,
        "Microsoft Corporation",
        Some("mpssvc"),
    )];
    all_providers.extend(providers);
    let mut all_sublayers = vec![sublayer(
        wk::FWPM_SUBLAYER_MPSSVC_WF,
        "Subnivel de Firewall de Windows",
        2,
        Some(wk::FWPM_PROVIDER_MPSSVC_WF),
    )];
    all_sublayers.extend(sublayers);
    WfpSnapshot::new(SnapshotParts {
        providers: all_providers,
        sublayers: all_sublayers,
        layers: vec![connect_v4()],
        filters,
    })
}

/// Un descarte de `java.exe` en `ALE_AUTH_CONNECT_V4` por el filtro `filter_id`.
fn drop_event(filter_id: u64) -> NetEvent {
    NetEvent {
        time: UtcTime::from_unix_seconds(1_797_613_014),
        kind: NetEventKind::ClassifyDrop {
            filter_id,
            layer_id: CONNECT_V4_ID,
            direction: Direction::Outbound,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        },
        ip_protocol: Some(6),
        local_addr: None,
        remote_addr: Some("192.0.2.1".parse().unwrap()),
        local_port: None,
        remote_port: Some(443),
        app_id: Some(JAVA.into()),
        user_sid: None,
        package_sid: None,
    }
}

/// Un cortafuegos ajeno con su subcapa de peso `weight` y un bloqueo (filtro 500).
fn foreign(weight: u16, service: Option<&str>) -> WfpSnapshot {
    snapshot(
        vec![provider(OTHER_PROVIDER, "OtroWall", service)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "OtroWall sublayer",
            weight,
            Some(OTHER_PROVIDER),
        )],
        vec![filter(
            500,
            "OtroWall block",
            ActionType::Block,
            OTHER_SUBLAYER,
            Some(OTHER_PROVIDER),
        )],
    )
}

/// Lo que dice Windows cuando no deja mirar algo.
fn denied() -> ProbeReason {
    ProbeReason::windows_message("acceso denegado")
}

/// Un error cualquiera, por acceso denegado.
fn denied_error() -> ProbeError {
    ProbeError {
        what: ProbeSubject::AnyService,
        reason: denied(),
    }
}

/// Las notas del diagnóstico, redactadas en español.
fn notes(diagnosis: &Diagnosis) -> Vec<String> {
    diagnosis
        .notes
        .iter()
        .map(|n| crate::texts::notes::note(Lang::Es, n))
        .collect()
}

/// El diagnóstico, escrito y leído como viaja por el named pipe.
fn round_trip(diagnosis: &Diagnosis) -> Diagnosis {
    let json = serde_json::to_string(diagnosis).expect("se escribe");
    serde_json::from_str(&json).expect("se lee")
}

/// El texto en una sola línea: las frases se pueden partir en cualquier espacio. De paso, comprueba
/// lo que cualquier diagnóstico cumple en los dos idiomas.
fn flat_text(diagnosis: &Diagnosis) -> String {
    idiomas::check_both_languages(diagnosis);
    render_text(diagnosis, Lang::Es)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn check_text_width(diagnosis: &Diagnosis) {
    for line in render_text(diagnosis, Lang::Es).lines() {
        // Solo una palabra suelta (una ruta) puede pasarse del ancho.
        assert!(
            line.chars().count() <= 76 || !line.trim().contains(' '),
            "línea demasiado larga: {line:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Un test por caso de la tabla del plan
// ---------------------------------------------------------------------------------------------

#[test]
fn caso_a_bloqueo_del_firewall_de_windows() {
    let snap = snapshot(
        vec![],
        vec![],
        vec![filter(
            70,
            "Query User {java}",
            ActionType::Block,
            wk::FWPM_SUBLAYER_MPSSVC_WF,
            Some(wk::FWPM_PROVIDER_MPSSVC_WF),
        )],
    );
    let probe = FakeProbe::default().with_service("mpssvc", true);
    let d = explain_event(&snap, &drop_event(70), &probe);

    assert_eq!(d.case, Some(Case::WindowsFirewall));
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.category, OwnerCategory::WindowsFirewall);
    assert_eq!(owner.state, InstallState::Installed);
    assert_eq!(d.strength, Some(BlockStrength::Hard));
    assert_eq!(
        d.arbitration.as_ref().unwrap().rewall,
        RewallPosition::Above
    );
    // Permitir duro en ReWALL o cambiar la regla del firewall.
    assert!(matches!(
        d.actions.as_slice(),
        [Action::HardPermit { app_id, .. }, Action::ChangeFirewallRule { rule_name }]
            if app_id == JAVA && rule_name == "Query User {java}"
    ));
    let text = flat_text(&d);
    assert!(
        text.contains("la regla «Query User {java}» del Firewall de Windows"),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn caso_a_se_reconoce_por_la_subcapa_aunque_el_filtro_no_tenga_proveedor() {
    let snap = snapshot(
        vec![],
        vec![],
        vec![filter(
            71,
            "Regla",
            ActionType::Block,
            wk::FWPM_SUBLAYER_MPSSVC_WF,
            None,
        )],
    );
    let d = explain_event(
        &snap,
        &drop_event(71),
        &FakeProbe::default().with_service("mpssvc", true),
    );
    assert_eq!(d.case, Some(Case::WindowsFirewall));
    // El proveedor sale de la subcapa.
    let provider = d.provider.as_ref().unwrap();
    assert_eq!(provider.key, wk::FWPM_PROVIDER_MPSSVC_WF);
    assert!(provider.from_sublayer);
}

#[test]
fn caso_b_ajeno_instalado_por_debajo_de_rewall() {
    let snap = foreign(0x1000, Some("otrowallsvc"));
    let probe = FakeProbe::default().with_service("otrowallsvc", true);
    let d = explain_event(&snap, &drop_event(500), &probe);

    assert_eq!(d.case, Some(Case::ForeignBelow));
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.category, OwnerCategory::ThirdParty);
    assert_eq!(owner.state, InstallState::Installed);
    assert!(owner.evidence.contains(&Evidence::Service {
        name: "otrowallsvc".into(),
        state: ServiceState::Present {
            start_type: StartType::Automatic,
            running: true
        }
    }));
    let arb = d.arbitration.as_ref().unwrap();
    assert_eq!(arb.weight, 0x1000);
    assert_eq!(arb.rewall_weight, REWALL_SUBLAYER_WEIGHT);
    assert_eq!(arb.rewall, RewallPosition::Above);
    // Permitir duro en ReWALL, avisando de qué anula.
    assert_eq!(
        d.actions,
        vec![Action::HardPermit {
            app_id: JAVA.into(),
            overrides: OwnerName::Given("OtroWall".into())
        }]
    );
    assert!(
        notes(&d).iter().any(|n| n.contains("kill switch")),
        "{:?}",
        d.notes
    );
    let text = flat_text(&d);
    assert!(
        text.contains("del programa OtroWall, que sigue instalado"),
        "{text}"
    );
    assert!(text.contains("sí podría ganarle"), "{text}");
    check_text_width(&d);
}

#[test]
fn caso_c_ajeno_instalado_empatado_con_rewall_en_0xffff() {
    let snap = foreign(0xFFFF, Some("otrowallsvc"));
    let probe = FakeProbe::default().with_service("otrowallsvc", true);
    let d = explain_event(&snap, &drop_event(500), &probe);

    assert_eq!(d.case, Some(Case::ForeignAboveOrTie));
    assert_eq!(d.arbitration.as_ref().unwrap().rewall, RewallPosition::Tie);
    // Remitir al programa dueño; nada de permitir ni de borrar.
    assert_eq!(
        d.actions,
        vec![Action::AskOwner {
            owner_name: OwnerName::Given("OtroWall".into())
        }]
    );
    // El empate se dice como tal.
    assert!(
        notes(&d).iter().any(|n| n.contains("empate")),
        "{:?}",
        d.notes
    );
    let text = flat_text(&d);
    assert!(text.contains("Con un empate"), "{text}");
    assert!(!text.contains("sí podría ganarle"), "{text}");
    check_text_width(&d);
}

#[test]
fn caso_c_ajeno_por_encima_de_rewall_si_su_peso_fuera_menor() {
    // Con pesos de 16 bits y ReWALL en 0xFFFF nadie puede pesar más: la comparación se prueba
    // con un peso de ReWALL hipotético.
    assert_eq!(position(0x9000, 0x8000), RewallPosition::Below);
    assert_eq!(position(0x8000, 0x8000), RewallPosition::Tie);
    assert_eq!(position(0x7FFF, 0x8000), RewallPosition::Above);
    assert_eq!(
        position(0xFFFE, REWALL_SUBLAYER_WEIGHT),
        RewallPosition::Above
    );
    assert_eq!(
        position(0xFFFF, REWALL_SUBLAYER_WEIGHT),
        RewallPosition::Tie
    );
}

/// Un cortafuegos desinstalado: proveedor sin servicio, filtros con la ruta de su programa y
/// un catch-all sin `providerKey` (el proveedor sale de su subcapa).
fn orphan_snapshot() -> WfpSnapshot {
    let mut allow_self = filter(
        601,
        "Allow viejowall.exe",
        ActionType::Permit,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    allow_self.conditions = vec![app_id(
        r"\device\harddiskvolume2\program files\viejowall\viejowall.exe",
    )];
    let mut allow_curl = filter(
        602,
        "Allow curl.exe",
        ActionType::Permit,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    allow_curl.conditions = vec![app_id(r"\device\harddiskvolume2\windows\system32\curl.exe")];
    snapshot(
        vec![provider(OTHER_PROVIDER, "ViejoWall", None)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "ViejoWall sublayer",
            0xFFFE,
            Some(OTHER_PROVIDER),
        )],
        vec![
            filter(
                600,
                "ViejoWall catch-all",
                ActionType::Block,
                OTHER_SUBLAYER,
                None,
            ),
            allow_self,
            allow_curl,
        ],
    )
}

#[test]
fn caso_d_ajeno_huerfano_sin_servicio_y_sin_carpeta() {
    let snap = orphan_snapshot();
    let d = explain_event(&snap, &drop_event(600), &FakeProbe::with_files(&[JAVA_DOS]));

    assert_eq!(d.case, Some(Case::Orphan));
    let provider = d.provider.as_ref().unwrap();
    assert_eq!(provider.name, "ViejoWall");
    assert_eq!(provider.service_name, None);
    assert!(provider.from_sublayer);
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.state, InstallState::NotInstalled);
    assert_eq!(owner.evidence[0], Evidence::NoServiceDeclared);
    // Solo la ruta que parece suya (no la de curl) y, desde el prompt 09 (ampliado con la
    // aprobación del usuario), que no aparece entre los programas instalados.
    assert_eq!(
        owner.evidence[1..],
        [
            Evidence::Program {
                nt_path: r"\device\harddiskvolume2\program files\viejowall\viejowall.exe".into(),
                path: Some(r"C:\program files\viejowall\viejowall.exe".into()),
                exists: Some(false),
                folder: Some(r"C:\program files\viejowall".into()),
                folder_exists: Some(false),
                error: None,
            },
            Evidence::NoUninstallEntry,
        ]
    );
    // Borrar todo lo del proveedor (3 filtros y su subcapa), solo el filtro, o permitir duro
    // porque ReWALL (0xFFFF) pesa más que 0xFFFE.
    assert_eq!(
        d.actions,
        vec![
            Action::DeleteProviderObjects {
                provider_key: Key::Guid(OTHER_PROVIDER),
                provider_name: "ViejoWall".into(),
                filters: 3,
                sublayers: 1,
            },
            Action::DeleteFilter {
                filter_id: 600,
                filter_key: snap.filter_by_id(600).unwrap().key.clone(),
                filter_name: "ViejoWall catch-all".into(),
            },
            Action::HardPermit {
                app_id: JAVA.into(),
                overrides: OwnerName::Given("ViejoWall".into())
            },
        ]
    );
    let text = flat_text(&d);
    assert!(
        text.contains(
            "que NO está instalado (no tiene servicio, su carpeta ya no existe y no aparece \
             entre los programas instalados)"
        ),
        "{text}"
    );
    assert!(text.contains(JAVA_DOS), "{text}");
    check_text_width(&d);
}

#[test]
fn caso_d_tambien_si_su_servicio_ya_no_existe() {
    let snap = foreign(0x1000, Some("otrowallsvc"));
    let d = explain_event(&snap, &drop_event(500), &FakeProbe::default());
    assert_eq!(d.case, Some(Case::Orphan));
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.state, InstallState::NotInstalled);
    // Ampliado en el prompt 09, con la aprobación del usuario: tampoco aparece entre los
    // programas instalados.
    assert_eq!(
        owner.evidence,
        vec![
            Evidence::Service {
                name: "otrowallsvc".into(),
                state: ServiceState::Missing
            },
            Evidence::NoUninstallEntry,
        ]
    );
    assert!(flat_text(&d).contains(
        "su servicio «otrowallsvc» ya no existe y no aparece entre los programas instalados"
    ));
}

#[test]
fn caso_d_no_con_su_servicio_ausente_y_un_programa_sin_comprobar() {
    // Su servicio ya no existe, pero uno de sus filtros nombra un programa suyo en un volumen
    // que no se puede mirar: puede seguir instalado, y no se ofrece borrar nada (F-bce9c59602).
    let mut own = filter(
        501,
        "OtroWall permit",
        ActionType::Permit,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    own.conditions = vec![app_id(r"\device\harddiskvolume9\otrowall\otrowall.exe")];
    let block = filter(
        500,
        "OtroWall block",
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "OtroWall", Some("otrowallsvc"))],
        vec![sublayer(
            OTHER_SUBLAYER,
            "OtroWall sublayer",
            0x1000,
            Some(OTHER_PROVIDER),
        )],
        vec![block, own],
    );
    let d = explain_event(&snap, &drop_event(500), &FakeProbe::default());
    assert_eq!(d.owner.as_ref().unwrap().state, InstallState::Unknown);
    assert!(
        !d.actions.iter().any(|a| matches!(
            a,
            Action::DeleteProviderObjects { .. } | Action::DeleteFilter { .. }
        )),
        "{:?}",
        d.actions
    );
}

#[test]
fn caso_e_callout() {
    let mut f = filter(
        800,
        "Port scan",
        ActionType::CalloutTerminating,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    f.action.callout_key = Some(Key::Guid(CALLOUT));
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "OtroWall", Some("otrowallsvc"))],
        vec![sublayer(
            OTHER_SUBLAYER,
            "OtroWall sublayer",
            0x10,
            Some(OTHER_PROVIDER),
        )],
        vec![f],
    );
    let probe = FakeProbe::default().with_service("otrowallsvc", true);
    let d = explain_event(&snap, &drop_event(800), &probe);

    assert_eq!(d.case, Some(Case::Callout));
    assert_eq!(d.strength, Some(BlockStrength::Callout));
    assert_eq!(
        d.filter.as_ref().unwrap().callout_key,
        Some(Key::Guid(CALLOUT))
    );
    // Solo explicar.
    assert!(d.actions.is_empty());
    let text = flat_text(&d);
    assert!(text.contains("driver"), "{text}");
    assert!(text.contains("ReWALL solo puede explicarlo"), "{text}");
    check_text_width(&d);
}

#[test]
fn caso_f_regla_de_rewall() {
    let snap = snapshot(
        vec![provider(REWALL_PROVIDER, "ReWALL", Some("rewall"))],
        vec![sublayer(
            REWALL_SUBLAYER,
            "ReWALL",
            REWALL_SUBLAYER_WEIGHT,
            Some(REWALL_PROVIDER),
        )],
        vec![filter(
            900,
            "Bloquear java.exe",
            ActionType::Block,
            REWALL_SUBLAYER,
            Some(REWALL_PROVIDER),
        )],
    );
    let d = explain_event(&snap, &drop_event(900), &FakeProbe::default());

    assert_eq!(d.case, Some(Case::Rewall));
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.category, OwnerCategory::Rewall);
    assert_eq!(owner.state, InstallState::Installed);
    assert_eq!(owner.evidence, vec![Evidence::OwnProvider]);
    // Cambiarla.
    assert_eq!(
        d.actions,
        vec![Action::EditRewallRule {
            filter_key: snap.filter_by_id(900).unwrap().key.clone(),
            filter_name: "Bloquear java.exe".into()
        }]
    );
    let text = flat_text(&d);
    assert!(
        text.contains("una regla de ReWALL: «Bloquear java.exe»"),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn caso_g_filtro_desaparecido() {
    let snap = foreign(0x1000, None);
    let d = explain_event(&snap, &drop_event(4242), &FakeProbe::default());

    assert_eq!(d.verdict, Verdict::Blocked);
    assert_eq!(d.case, Some(Case::FilterGone));
    assert_eq!(d.filter, None);
    assert_eq!(d.filter_id, Some(4242));
    assert_eq!(d.layer.as_ref().unwrap().name, "ALE_AUTH_CONNECT_V4");
    // Volver a probar.
    assert_eq!(d.actions, vec![Action::Retry]);
    assert!(
        notes(&d).iter().any(|n| n.contains("dinámica")),
        "{:?}",
        d.notes
    );
    let text = flat_text(&d);
    assert!(
        text.contains("un filtro que ya no existe (identificador 4242)"),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn caso_h_capability_drop() {
    let snap = foreign(0x1000, None);
    let mut event = drop_event(500);
    event.kind = NetEventKind::CapabilityDrop {
        capability: 0,
        filter_id: 500,
        is_loopback: false,
    };
    event.package_sid = Some("S-1-15-2-1".into());
    let d = explain_event(&snap, &event, &FakeProbe::default());

    assert_eq!(d.case, Some(Case::Capability));
    assert_eq!(d.strength, Some(BlockStrength::Capability));
    assert_eq!(d.program.package_sid.as_deref(), Some("S-1-15-2-1"));
    // Nada que ofrecer.
    assert!(d.actions.is_empty());
    let text = flat_text(&d);
    assert!(text.contains("no declara que necesite la red"), "{text}");
    check_text_width(&d);
}

#[test]
fn regresion_un_filtro_ajeno_en_la_subcapa_de_rewall_no_es_de_rewall() {
    // Otro programa mete un filtro con SU proveedor en la subcapa de ReWALL: es ajeno, y ReWALL
    // no debe ofrecer "cambiar su regla" (lo ajeno no se toca sin permiso, CLAUDE.md).
    let snap = snapshot(
        vec![
            provider(REWALL_PROVIDER, "ReWALL", Some("rewall")),
            provider(OTHER_PROVIDER, "OtroWall", Some("otrowallsvc")),
        ],
        vec![sublayer(
            REWALL_SUBLAYER,
            "ReWALL",
            REWALL_SUBLAYER_WEIGHT,
            Some(REWALL_PROVIDER),
        )],
        vec![
            filter(
                901,
                "Intruso",
                ActionType::Block,
                REWALL_SUBLAYER,
                Some(OTHER_PROVIDER),
            ),
            // Sin proveedor propio: responde el de la subcapa, que sí es ReWALL.
            filter(902, "Propio", ActionType::Block, REWALL_SUBLAYER, None),
        ],
    );
    let probe = FakeProbe::default().with_service("otrowallsvc", true);
    let d = explain_event(&snap, &drop_event(901), &probe);
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.category, OwnerCategory::ThirdParty);
    assert_eq!(owner.name.text(Lang::Es), "OtroWall");
    assert_ne!(d.case, Some(Case::Rewall));
    assert!(
        !d.actions
            .iter()
            .any(|a| matches!(a, Action::EditRewallRule { .. }))
    );

    let d = explain_event(&snap, &drop_event(902), &probe);
    assert_eq!(d.case, Some(Case::Rewall));
}

// ---------------------------------------------------------------------------------------------
// Dueño: ¿sigue instalado?
// ---------------------------------------------------------------------------------------------

#[test]
fn dueno_con_el_programa_en_su_sitio_sigue_instalado() {
    let snap = orphan_snapshot();
    let probe = FakeProbe::with_files(&[r"C:\Program Files\ViejoWall\viejowall.exe"]);
    let d = explain_event(&snap, &drop_event(600), &probe);
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.state, InstallState::Installed);
    // No es basura: ReWALL pesa más, así que es el caso B.
    assert_eq!(d.case, Some(Case::ForeignBelow));
    assert!(
        flat_text(&d).contains(r"su programa sigue en C:\Program Files\ViejoWall\viejowall.exe")
    );
}

#[test]
fn dueno_sin_programa_pero_con_carpeta_probablemente_no_instalado() {
    let snap = orphan_snapshot();
    let probe = FakeProbe::with_files(&[r"C:\Program Files\ViejoWall\config.toml"]);
    let d = explain_event(&snap, &drop_event(600), &probe);
    assert_eq!(
        d.owner.as_ref().unwrap().state,
        InstallState::ProbablyNotInstalled
    );
    assert_eq!(d.case, Some(Case::Orphan));
    let text = flat_text(&d);
    assert!(
        text.contains("que probablemente ya no está instalado"),
        "{text}"
    );
    assert!(text.contains("parece un resto"), "{text}");
}

#[test]
fn dueno_sin_servicio_ni_rutas_propias_no_se_sabe() {
    // El proveedor no tiene servicio y ninguno de sus filtros lleva una ruta suya: no hay
    // pruebas para decir que no está instalado, así que no se ofrece borrar nada.
    let snap = foreign(0x1000, None);
    let d = explain_event(&snap, &drop_event(500), &FakeProbe::default());
    assert_eq!(d.owner.as_ref().unwrap().state, InstallState::Unknown);
    assert_eq!(d.case, Some(Case::ForeignBelow));
    assert!(
        notes(&d)
            .iter()
            .any(|n| n.contains("No se sabe si OtroWall sigue instalado"))
    );
    assert!(!d.actions.iter().any(|a| matches!(
        a,
        Action::DeleteProviderObjects { .. } | Action::DeleteFilter { .. }
    )));
}

#[test]
fn si_no_se_puede_comprobar_el_servicio_no_se_sabe() {
    let snap = foreign(0x1000, Some("otrowallsvc"));
    let probe = FakeProbe {
        services_fail: true,
        ..FakeProbe::default()
    };
    let d = explain_event(&snap, &drop_event(500), &probe);
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.state, InstallState::Unknown);
    assert!(
        matches!(&owner.evidence[0], Evidence::ServiceUnchecked { name, error }
        if name == "otrowallsvc" && error.text(Lang::Es).contains("acceso denegado"))
    );
    assert_ne!(d.case, Some(Case::Orphan));
}

#[test]
fn las_rutas_propias_que_se_comprueban_tienen_limite() {
    // Un estado de WFP con muchas rutas "propias" no debe provocar consultas sin límite.
    let mut filters = vec![filter(
        600,
        "catch-all",
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    )];
    for i in 0..50 {
        let mut f = filter(
            1000 + i,
            "Allow",
            ActionType::Permit,
            OTHER_SUBLAYER,
            Some(OTHER_PROVIDER),
        );
        f.conditions = vec![app_id(&format!(
            r"\device\harddiskvolume2\viejowall{i}\viejowall.exe"
        ))];
        filters.push(f);
    }
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "ViejoWall", None)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "ViejoWall sublayer",
            0x1000,
            Some(OTHER_PROVIDER),
        )],
        filters,
    );
    let probe = FakeProbe::default();
    let d = explain_event(&snap, &drop_event(600), &probe);
    let programs = d
        .owner
        .as_ref()
        .unwrap()
        .evidence
        .iter()
        .filter(|e| matches!(e, Evidence::Program { .. }))
        .count();
    assert_eq!(programs, MAX_OWN_PROGRAMS);
    // Un archivo y, como mucho, una carpeta por programa.
    assert!(probe.file_checks.get() <= 2 * MAX_OWN_PROGRAMS);
}

/// Un proveedor cuyos filtros nombran `copies` copias viejas de su programa, que ya no están
/// (ni ellas ni sus carpetas), y después su programa de verdad, que sigue instalado.
fn many_copies_snapshot(copies: u64) -> WfpSnapshot {
    let mut filters = vec![filter(
        600,
        "catch-all",
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    )];
    let paths = (0..copies)
        .map(|i| format!(r"\device\harddiskvolume2\copia{i}\viejowall\viejowall.exe"))
        .chain([r"\device\harddiskvolume2\program files\viejowall\viejowall.exe".to_owned()]);
    for (i, path) in (1000..).zip(paths) {
        let mut f = filter(
            i,
            "Allow",
            ActionType::Permit,
            OTHER_SUBLAYER,
            Some(OTHER_PROVIDER),
        );
        f.conditions = vec![app_id(&path)];
        filters.push(f);
    }
    snapshot(
        vec![provider(OTHER_PROVIDER, "ViejoWall", None)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "ViejoWall sublayer",
            0x1000,
            Some(OTHER_PROVIDER),
        )],
        filters,
    )
}

#[test]
fn regresion_los_programas_que_deja_sin_mirar_el_tope_impiden_el_no_instalado() {
    // Auditoría de la fase 1, F-e4eea91b07: el tope deja sin comprobar el programa de verdad,
    // que es el último de sus filtros. Que falten los que sí se miraron no prueba que el dueño
    // no esté (I13, W2): no puede salir "NO instalado", y la salida dice que no se pudo
    // comprobar todo.
    let snap = many_copies_snapshot(MAX_OWN_PROGRAMS as u64);
    let probe = FakeProbe::with_files(&[r"C:\Program Files\ViejoWall\viejowall.exe"]);
    let d = explain_event(&snap, &drop_event(600), &probe);
    let owner = d.owner.as_ref().unwrap();
    assert_ne!(owner.state, InstallState::NotInstalled, "{owner:?}");
    let text = flat_text(&d);
    assert!(!text.contains("que NO está instalado"), "{text}");
    assert!(text.contains("no se pudo comprobar todo"), "{text}");
    check_text_width(&d);
}

#[test]
fn regresion_el_programa_del_dueno_se_busca_con_sus_letras() {
    // Revisión de la rama (prompt 14d; variante de X-e45e7450ad): la ruta del programa del dueño
    // se pasaba a minúsculas Unicode antes de buscarlo en el disco. Con el signo Kelvin o la `İ`
    // turca es la ruta de otro archivo, que no existe, y un dueño instalado salía "NO instalado"
    // (I13, W2).
    //
    // Se mira la ruta por la que se pregunta: `FakeProbe` compara plegando Unicode, y NTFS no.
    for nt in [
        "\\device\\harddiskvolume2\\\u{212a}arpeta\\viejowall\\viejowall.exe",
        "\\device\\harddiskvolume2\\\u{130}stanbul\\viejowall\\viejowall.exe",
    ] {
        let mut parts = many_copies_snapshot(0).into_parts();
        parts.filters[1].conditions = vec![app_id(nt)];
        let snap = WfpSnapshot::new(parts);
        let d = explain_event(&snap, &drop_event(600), &FakeProbe::default());
        let asked: Vec<&str> = d
            .owner
            .iter()
            .flat_map(|o| &o.evidence)
            .filter_map(|e| match e {
                Evidence::Program { nt_path, .. } => Some(nt_path.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(asked, [nt]);
    }
}

#[test]
fn sin_programas_de_mas_el_tope_no_dice_que_falte_nada() {
    // Con justo el tope de programas propios, todos se comprueban: no queda nada sin mirar.
    let snap = many_copies_snapshot(MAX_OWN_PROGRAMS as u64 - 1);
    let probe = FakeProbe::with_files(&[r"C:\Program Files\ViejoWall\viejowall.exe"]);
    let d = explain_event(&snap, &drop_event(600), &probe);
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.state, InstallState::Installed);
    assert!(!flat_text(&d).contains("no se pudo comprobar todo"));
}

#[test]
fn un_proveedor_de_nombre_corto_no_casa_con_cualquier_ruta() {
    let mut f = filter(
        600,
        "catch-all",
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    f.conditions = vec![app_id(r"\device\harddiskvolume2\x\x.exe")];
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "X", None)],
        vec![sublayer(OTHER_SUBLAYER, "X", 0x1000, Some(OTHER_PROVIDER))],
        vec![f],
    );
    let d = explain_event(&snap, &drop_event(600), &FakeProbe::default());
    assert_eq!(
        d.owner.as_ref().unwrap().evidence,
        vec![Evidence::NoServiceDeclared]
    );
}

// ---------------------------------------------------------------------------------------------
// Otros pasos y la salida
// ---------------------------------------------------------------------------------------------

#[test]
fn un_evento_que_no_es_un_descarte_no_se_explica() {
    let mut event = drop_event(500);
    event.kind = NetEventKind::Other(1);
    let d = explain_event(&foreign(0x1000, None), &event, &FakeProbe::default());
    assert_eq!(d.verdict, Verdict::Unknown);
    assert_eq!(d.case, None);
    assert!(d.actions.is_empty());
    assert!(render_text(&d, Lang::Es).starts_with("No hay nada que explicar."));
}

#[test]
fn las_subcapas_con_mas_peso_en_la_capa_se_listan() {
    // Una subcapa más pesada con filtros en la capa y otra sin filtros en ella.
    const HEAVY: Guid = Guid::from_u128(0x0d1a6000_0000_4000_8000_0000000000aa);
    const EMPTY: Guid = Guid::from_u128(0x0d1a6000_0000_4000_8000_0000000000bb);
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "OtroWall", Some("otrowallsvc"))],
        vec![
            sublayer(
                OTHER_SUBLAYER,
                "OtroWall sublayer",
                0x1000,
                Some(OTHER_PROVIDER),
            ),
            sublayer(HEAVY, "Pesada", 0x2000, None),
            sublayer(EMPTY, "Vacía", 0x3000, None),
        ],
        vec![
            filter(
                500,
                "OtroWall block",
                ActionType::Block,
                OTHER_SUBLAYER,
                Some(OTHER_PROVIDER),
            ),
            filter(501, "Pesada permit", ActionType::Permit, HEAVY, None),
        ],
    );
    let probe = FakeProbe::default().with_service("otrowallsvc", true);
    let d = explain_event(&snap, &drop_event(500), &probe);
    let arb = d.arbitration.as_ref().unwrap();
    let heavier: Vec<&str> = arb.heavier.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(heavier, ["Pesada"]);
    // La de Windows más alta de la foto es la del firewall (peso 2).
    assert_eq!(arb.top_windows.as_ref().unwrap().weight, 2);
    let text = flat_text(&d);
    assert!(
        text.contains("La subcapa con más peso que actúa aquí no le dio un permiso duro"),
        "{text}"
    );
    assert!(
        text.contains("por encima de todas las de Windows (la más alta pesa 0x0002)"),
        "{text}"
    );
}

#[test]
fn una_capa_de_descartes_se_dice() {
    let mut snap = foreign(0x1000, None).into_parts();
    snap.layers.push(LayerInfo {
        key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD),
        layer_id: 49,
        name: String::new(),
    });
    let snap = WfpSnapshot::new(snap);
    let mut event = drop_event(500);
    if let NetEventKind::ClassifyDrop { layer_id, .. } = &mut event.kind {
        *layer_id = 49;
    }
    let d = explain_event(&snap, &event, &FakeProbe::default());
    let layer = d.layer.as_ref().unwrap();
    assert!(layer.discard);
    assert_eq!(layer.name, "ALE_AUTH_CONNECT_V4_DISCARD");
    assert!(notes(&d).iter().any(|n| n.contains("es de descartes")));
    // Y que el filtro está en otra capa que la del evento.
    assert!(notes(&d).iter().any(|n| n.contains("otra capa")));
}

#[test]
fn el_diagnostico_va_y_vuelve_por_json() {
    let snap = orphan_snapshot();
    let d = explain_event(&snap, &drop_event(600), &FakeProbe::default());
    let json = render_json(&d, Lang::Es).unwrap();
    assert_eq!(round_trip(&d), d);
    // El caso va como su letra.
    assert!(json.contains("\"case\": \"D\""), "{json}");
}

#[test]
fn un_programa_sin_ruta_se_dice_sin_identificar() {
    let mut event = drop_event(500);
    event.app_id = None;
    let d = explain_event(&foreign(0x1000, None), &event, &FakeProbe::default());
    assert_eq!(d.program.exe_name, None);
    // Sin ruta no se puede crear un permiso para el programa.
    assert!(
        d.actions
            .iter()
            .all(|a| !matches!(a, Action::HardPermit { .. }))
    );
    assert!(
        render_text(&d, Lang::Es).starts_with("Un programa sin identificar no tiene internet.")
    );
}

// ---------------------------------------------------------------------------------------------
// Paso 9 y diagnóstico sin evento (simulador)
// ---------------------------------------------------------------------------------------------

const CURL: &str = r"\device\harddiskvolume2\windows\system32\curl.exe";
const NODE: &str = r"\device\harddiskvolume2\program files\nodejs\node.exe";

/// Como amwall: un catch-all de rango 8 y una lista blanca de rango 9 (más peso), con un
/// permiso para otro programa que solo vale para el puerto 8080 y otro de rango 7 (menos peso).
fn whitelist_snapshot() -> WfpSnapshot {
    let allow = |id, name: &str, path: &str, range: u8| {
        let mut f = filter(
            id,
            name,
            ActionType::Permit,
            OTHER_SUBLAYER,
            Some(OTHER_PROVIDER),
        );
        f.flags = Flags::new(PERSISTENT);
        f.weight = RequestedWeight::Range(range);
        f.effective_weight = u64::from(range) << 60;
        f.conditions = vec![app_id(path)];
        f
    };
    let mut java_8080 = allow(704, "Allow java.exe 8080", JAVA, 9);
    java_8080.conditions.push(Condition {
        field: Key::Guid(wk::FWPM_CONDITION_IP_REMOTE_PORT),
        match_type: MatchType::Equal,
        value: ConditionValue::U16(8080),
    });
    snapshot(
        vec![provider(OTHER_PROVIDER, "ViejoWall", None)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "ViejoWall sublayer",
            0xFFFE,
            Some(OTHER_PROVIDER),
        )],
        vec![
            filter(
                700,
                "ViejoWall catch-all",
                ActionType::Block,
                OTHER_SUBLAYER,
                None,
            ),
            allow(701, "Allow curl.exe", CURL, 9),
            allow(702, "Allow node.exe", NODE, 9),
            allow(
                703,
                "Allow viejowall.exe",
                r"\device\harddiskvolume2\program files\viejowall\viejowall.exe",
                7,
            ),
            java_8080,
        ],
    )
}

#[test]
fn paso_9_permisos_de_mas_peso_para_otros_programas() {
    let snap = whitelist_snapshot();
    let d = explain_event(&snap, &drop_event(700), &FakeProbe::default());
    let others = d.others.as_ref().expect("paso 9");
    // curl y node; no viejowall.exe (menos peso que el bloqueo).
    assert_eq!(others.permits, 2);
    assert_eq!(others.programs, 2);
    assert_eq!(others.examples, ["curl.exe", "node.exe"]);
    // El de java.exe solo vale para el puerto 8080: es suyo, pero no sirve para el 443.
    assert_eq!(others.own, 1);
    let text = flat_text(&d);
    assert!(
        text.contains(
            "Otros sí En la misma subcapa hay permisos con más peso que este bloqueo para otros \
             2 programas (curl.exe, node.exe): por eso esos sí tienen internet. Hay uno para \
             java.exe, pero no sirve para esta conexión."
        ),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn paso_9_no_se_dice_si_no_hay_permisos_ni_programa() {
    // Sin lista blanca.
    let d = explain_event(
        &foreign(0x1000, None),
        &drop_event(500),
        &FakeProbe::default(),
    );
    assert_eq!(d.others, None);
    assert!(!flat_text(&d).contains("Otros sí"));
    // Sin programa no se sabe cuáles son "otros".
    let mut event = drop_event(700);
    event.app_id = None;
    let d = explain_event(&whitelist_snapshot(), &event, &FakeProbe::default());
    assert_eq!(d.others, None);
}

#[test]
fn sin_evento_un_programa_bloqueado_se_explica_como_un_evento() {
    let snap = whitelist_snapshot();
    let probe = FakeProbe::with_files(&[JAVA_DOS]);
    let d = explain_program(&snap, &Query::outbound_tcp(JAVA), &probe);
    let event = explain_event(&snap, &drop_event(700), &probe);
    assert_eq!(d.verdict, Verdict::Blocked);
    assert_eq!(d.filter_id, Some(700));
    assert_eq!(d.connection, None);
    assert_eq!(d.query, Some(Query::outbound_tcp(JAVA)));
    // La foto solo tiene ALE_AUTH_CONNECT_V4: v6 no tiene filtros y permite.
    let verdicts: Vec<_> = d
        .simulation
        .iter()
        .map(|s| (s.layer_name.as_str(), s.verdict))
        .collect();
    assert_eq!(
        verdicts,
        [
            ("ALE_AUTH_CONNECT_V4", Verdict::Blocked),
            ("ALE_AUTH_CONNECT_V6", Verdict::Permitted)
        ]
    );
    // El mismo análisis que el evento.
    assert_eq!(d.layer, event.layer);
    assert_eq!(d.filter, event.filter);
    assert_eq!(d.sublayer, event.sublayer);
    assert_eq!(d.provider, event.provider);
    assert_eq!(d.strength, event.strength);
    assert_eq!(d.owner, event.owner);
    assert_eq!(d.arbitration, event.arbitration);
    assert_eq!(d.case, Some(Case::Orphan));
    assert_eq!(d.case, event.case);
    assert_eq!(d.actions, event.actions);
    assert_eq!(d.others, event.others);
    // El permiso de java.exe para el 8080 es una excepción según el destino.
    let ex = &d.simulation[0].exceptions;
    assert_eq!(ex.len(), 1);
    assert_eq!(ex[0].verdict, Verdict::Permitted);
    let text = flat_text(&d);
    assert!(text.starts_with("java.exe no tiene internet."), "{text}");
    assert!(
        text.contains(
            "Conexión saliente por TCP a cualquier dirección. Sin evento: ReWALL lo deduce de \
             las reglas de WFP."
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "Resultado IPv4: bloqueado por «ViejoWall catch-all». IPv6: permitido (ningún \
             filtro lo para)."
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "Excepciones IPv4, según el destino: 1 filtro le daría paso («Allow java.exe 8080»)."
        ),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn sin_evento_un_programa_permitido_dice_que_filtro_le_da_paso() {
    let snap = whitelist_snapshot();
    let d = explain_program(&snap, &Query::outbound_tcp(CURL), &FakeProbe::default());
    assert_eq!(d.verdict, Verdict::Permitted);
    assert_eq!(d.filter_id, Some(701));
    assert_eq!(d.provider.as_ref().unwrap().name, "ViejoWall");
    assert_eq!(d.sublayer.as_ref().unwrap().weight, 0xFFFE);
    assert_eq!(d.case, None);
    assert_eq!(d.owner, None);
    assert!(d.actions.is_empty());
    let v4 = &d.simulation[0];
    assert_eq!(v4.overridden_count, 1);
    assert_eq!(v4.overridden[0].filter_id, 700);
    let text = flat_text(&d);
    assert!(text.starts_with("curl.exe tiene internet."), "{text}");
    assert!(
        text.contains(
            "Lo permite el filtro «Allow curl.exe», de ViejoWall, en la subcapa «ViejoWall \
             sublayer» (peso 0xFFFE)."
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "«Allow curl.exe» pesa más que «ViejoWall catch-all», que lo habría bloqueado, así \
             que decide antes. Es un permiso blando"
        ),
        "{text}"
    );
    assert!(text.contains("Nada: ya tiene paso."), "{text}");
    check_text_width(&d);
}

#[test]
fn sin_evento_un_callout_deja_el_veredicto_en_depende() {
    let mut f = filter(
        800,
        "Inspección",
        ActionType::CalloutTerminating,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    f.action.callout_key = Some(Key::Guid(CALLOUT));
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "OtroWall", Some("otrowallsvc"))],
        vec![sublayer(
            OTHER_SUBLAYER,
            "OtroWall sublayer",
            0x10,
            Some(OTHER_PROVIDER),
        )],
        vec![f],
    );
    let d = explain_program(&snap, &Query::outbound_tcp(JAVA), &FakeProbe::default());
    assert_eq!(d.verdict, Verdict::Depends);
    assert_eq!(d.filter_id, Some(800));
    let text = flat_text(&d);
    assert!(
        text.starts_with("No se puede asegurar si java.exe tiene internet."),
        "{text}"
    );
    assert!(
        text.contains("Lo decide el driver del filtro «Inspección» (un callout"),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn sin_evento_las_capas_dependen_de_la_direccion_y_del_destino() {
    let snap = whitelist_snapshot();
    let layers = |q: &Query| -> Vec<String> {
        explain_program(&snap, q, &FakeProbe::default())
            .simulation
            .into_iter()
            .map(|s| s.layer_name)
            .collect()
    };
    let inbound = Query {
        direction: Some(Direction::Inbound),
        ..Query::outbound_tcp(JAVA)
    };
    assert_eq!(
        layers(&inbound),
        ["ALE_AUTH_RECV_ACCEPT_V4", "ALE_AUTH_RECV_ACCEPT_V6"]
    );
    let to_v4 = Query {
        remote_addr: Some("192.0.2.1".parse().unwrap()),
        ..Query::outbound_tcp(JAVA)
    };
    assert_eq!(layers(&to_v4), ["ALE_AUTH_CONNECT_V4"]);
    let to_v6 = Query {
        remote_addr: Some("2001:db8::1".parse().unwrap()),
        ..Query::outbound_tcp(JAVA)
    };
    assert_eq!(layers(&to_v6), ["ALE_AUTH_CONNECT_V6"]);
    // Una consulta de entrada que se permite lo dice así.
    let d = explain_program(&snap, &inbound, &FakeProbe::default());
    assert!(render_text(&d, Lang::Es).starts_with("java.exe puede recibir conexiones."));
}

#[test]
fn sin_evento_y_sin_programa_se_dice_que_falta() {
    let query = Query {
        app_id: None,
        ..Query::outbound_tcp(JAVA)
    };
    let d = explain_program(&whitelist_snapshot(), &query, &FakeProbe::default());
    // Sin programa, los permisos de la lista blanca dependen; el catch-all bloquea igual.
    assert_eq!(d.verdict, Verdict::Blocked);
    assert_eq!(d.program.exe_name, None);
    assert!(
        notes(&d)
            .iter()
            .any(|n| n.contains("No se dijo qué programa es"))
    );
    assert_eq!(round_trip(&d), d);
}

// ---------------------------------------------------------------------------------------------
// La ruta del programa y las letras que no son ASCII (auditoría de la fase 1, X-e45e7450ad)
// ---------------------------------------------------------------------------------------------

const KEEPASS: &str = r"\device\harddiskvolume2\program files\keepass\keepass.exe";
/// Otro programa: la `K` es el signo Kelvin (U+212A). Para NTFS es otra ruta, y el kernel lo
/// deja tal cual en el appId (test de administrador), aunque su minúscula Unicode sea `k`.
const KELVIN: &str = "\\device\\harddiskvolume2\\program files\\\u{212a}eepass\\\u{212a}eepass.exe";

/// Un bloqueo de ViejoWall solo para el programa `path`.
fn app_block_snapshot(path: &str) -> WfpSnapshot {
    let mut block = filter(
        600,
        "Block one",
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    block.conditions = vec![app_id(path)];
    snapshot(
        vec![provider(OTHER_PROVIDER, "ViejoWall", None)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "ViejoWall sublayer",
            0x1000,
            Some(OTHER_PROVIDER),
        )],
        vec![block],
    )
}

#[test]
fn regresion_un_programa_no_hereda_la_regla_de_otro_por_el_signo_kelvin() {
    let snap = app_block_snapshot(KEEPASS);
    let probe = FakeProbe::default();
    let d = explain_program(&snap, &Query::outbound_tcp(KELVIN), &probe);
    assert_eq!(d.verdict, Verdict::Permitted);
    assert_eq!(d.filter_id, None);
    assert!(
        d.simulation.iter().all(|s| s.exceptions.is_empty()),
        "{:?}",
        d.simulation
    );
    // El de verdad sí, aunque llegue con mayúsculas ASCII.
    let d = explain_program(
        &snap,
        &Query::outbound_tcp(KEEPASS.to_ascii_uppercase()),
        &probe,
    );
    assert_eq!(d.verdict, Verdict::Blocked);
    assert_eq!(d.filter_id, Some(600));
}

#[test]
fn un_filtro_con_letras_que_el_kernel_pliega_no_bloquea_al_programa() {
    // El filtro, como lo crea FwpmGetAppIdFromFileName0 (con la `Ñ`); el programa, como lo
    // escribe el kernel (con la `ñ`). WFP compara byte a byte (D14): ese filtro no lo bloquea, y
    // no queda nada que dependa de cómo escriba Windows la ruta.
    let snap = app_block_snapshot(r"\device\harddiskvolume2\carpeta Ñandú\x.exe");
    let d = explain_program(
        &snap,
        &Query::outbound_tcp(r"\device\harddiskvolume2\carpeta ñandú\x.exe"),
        &FakeProbe::default(),
    );
    assert_eq!(d.verdict, Verdict::Permitted);
    assert_eq!(d.filter_id, None);
    let text = flat_text(&d);
    assert!(!text.contains("aún no evalúa"), "{text}");
    assert!(!text.contains("según cómo"), "{text}");
    check_text_width(&d);

    // Con la `ñ` del kernel sí lo bloquea, también si la consulta llega con la `Ñ`.
    let snap = app_block_snapshot(r"\device\harddiskvolume2\carpeta ñandú\x.exe");
    for path in [
        r"\device\harddiskvolume2\carpeta ñandú\x.exe",
        r"\device\harddiskvolume2\carpeta Ñandú\x.exe",
    ] {
        let d = explain_program(&snap, &Query::outbound_tcp(path), &FakeProbe::default());
        assert_eq!(d.verdict, Verdict::Blocked, "{path}");
        assert_eq!(d.filter_id, Some(600), "{path}");
    }
}

#[test]
fn una_letra_que_no_se_sabe_como_escribe_el_kernel_no_se_da_por_buena_ni_por_mala() {
    // El Ohm (U+2126) no está entre los alfabetos comprobados: no se afirma que el filtro bloquee
    // al programa, y el texto dice de qué depende (no que ReWALL no lo evalúe).
    let path = "\\device\\harddiskvolume2\\\u{2126}\\x.exe";
    let d = explain_program(
        &app_block_snapshot(path),
        &Query::outbound_tcp(path),
        &FakeProbe::default(),
    );
    assert_ne!(d.filter_id, Some(600));
    let text = flat_text(&d);
    assert!(!text.contains("aún no evalúa"), "{text}");
    assert!(
        text.contains("según cómo escriba Windows las letras no ASCII de su ruta"),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn regresion_los_ejemplos_de_otros_programas_salen_con_sus_letras() {
    // El paso 9 pasaba las rutas a minúsculas Unicode: el signo Kelvin salía como `k`, y el
    // ejemplo nombraba a otro programa.
    let mut allow = filter(
        701,
        "Allow",
        ActionType::Permit,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    allow.weight = RequestedWeight::Range(9);
    allow.effective_weight = 9 << 60;
    allow.conditions = vec![app_id(KELVIN)];
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "ViejoWall", None)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "ViejoWall sublayer",
            0x1000,
            Some(OTHER_PROVIDER),
        )],
        vec![
            filter(
                700,
                "catch-all",
                ActionType::Block,
                OTHER_SUBLAYER,
                Some(OTHER_PROVIDER),
            ),
            allow,
        ],
    );
    let d = explain_event(&snap, &drop_event(700), &FakeProbe::default());
    let others = d.others.as_ref().expect("paso 9");
    assert_eq!(others.examples, ["\u{212a}eepass.exe"]);
}
