//! Tests del protocolo, sin pipe: el transporte es una tira de bytes en memoria.

use std::io::{self, Cursor, Read, Write};
use std::net::IpAddr;

use rewall_diag::{
    Action, Arbitration, BlockStrength, Case, CategorySource, Connection, Diagnosis, Evidence,
    ExceptionGroup, ExceptionReason, FilterRef, FilterSummary, IdentityStatus, InstallState,
    KnownName, LayerSimulation, LayerSummary, Note, OthersAllowed, OwnerCategory, OwnerName,
    OwnerStatus, ProductKind, Program, ProviderSummary, Query, RewallPosition, SubLayerDecision,
    SubLayerResult, SubLayerSummary, UninstallMatch, Verdict,
};
use rewall_model::{
    Condition, ConditionValue, Direction, Key, MatchType, ProbeError, ProbeReason, ProbeSubject,
    ProgramIdentity, ServiceState, Signature, SignatureSource, StartType, UtcTime, VersionInfo,
    WindowsCode, WindowsError,
};

use crate::{BlockEntry, BlockId, ProgramPath};

mod cambios;
mod mensajes;
mod paginas;
mod textos;
mod topes;
mod trama;
mod version;

/// Un canal de mentira: lo que el otro lado ya ha mandado y lo que se le manda.
struct Duplex {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Duplex {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
        }
    }
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Una trama escrita a mano, sin pasar por el código que se prueba.
fn frame(body: &str) -> Vec<u8> {
    frame_bytes(body.as_bytes())
}

fn frame_bytes(body: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    bytes.extend_from_slice(body);
    bytes
}

const JAVA: &str = r"\device\harddiskvolume2\program files\java\jdk-21\bin\java.exe";

fn java() -> ProgramPath {
    ProgramPath::new(JAVA).unwrap()
}

fn key(n: u8) -> Key {
    Key::parse(&format!("{{c6d7462a-f26f-4f18-9f35-5ed442a6d9{n:02x}}}"))
}

fn denied() -> ProbeError {
    ProbeError {
        what: ProbeSubject::Service {
            name: "amwall".into(),
        },
        reason: ProbeReason::Windows(WindowsError {
            code: WindowsCode::Win32(5),
            message: "Acceso denegado.".into(),
        }),
    }
}

fn filter_ref() -> FilterRef {
    FilterRef {
        filter_id: 90_255,
        name: "Block «todo»\u{202e}\n".into(),
        action: "FWP_ACTION_BLOCK".into(),
        weight_range: 15,
        sublayer: "amwall".into(),
        sublayer_weight: Some(0xFFFE),
    }
}

fn conditions() -> Vec<Condition> {
    let blob = JAVA
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    [
        ConditionValue::Blob(blob),
        ConditionValue::Empty,
        ConditionValue::U64(u64::MAX),
        ConditionValue::I64(i64::MIN),
        ConditionValue::F64(0.1 + 0.2),
        ConditionValue::F32(f32::MIN_POSITIVE),
        ConditionValue::F64(f64::INFINITY),
        ConditionValue::ByteArray16([0xAB; 16]),
        ConditionValue::Sid("S-1-5-18".into()),
        ConditionValue::Range {
            low: Box::new(ConditionValue::U16(0)),
            high: Box::new(ConditionValue::U16(u16::MAX)),
        },
        ConditionValue::Unknown {
            data_type: "99".into(),
            raw: "\u{0}\u{7}\"\\".into(),
        },
    ]
    .into_iter()
    .map(|value| Condition {
        field: Key::Unknown("FWPM_CONDITION_NUEVA".into()),
        match_type: MatchType::Unknown("13".into()),
        value,
    })
    .collect()
}

fn owner() -> OwnerStatus {
    OwnerStatus {
        name: OwnerName::Given("amwall".into()),
        category: OwnerCategory::ThirdParty,
        kind: Some(ProductKind::Firewall),
        identified_by: CategorySource::Keyword {
            word: "firewall".into(),
        },
        state: InstallState::ProbablyNotInstalled,
        evidence: vec![
            Evidence::NoServiceDeclared,
            Evidence::Service {
                name: "amwall".into(),
                state: ServiceState::Present {
                    start_type: StartType::Other(9),
                    running: false,
                },
            },
            Evidence::ServiceUnchecked {
                name: "amwall".into(),
                error: denied(),
            },
            Evidence::KnownProgram {
                path: r"%ProgramFiles%\amwall\amwall.exe".into(),
                exists: None,
                folder: None,
                folder_exists: Some(false),
                error: Some(denied()),
            },
            Evidence::UninstallEntry {
                display_name: "amwall".into(),
                publisher: None,
                version: Some("1.0".into()),
                matched_by: UninstallMatch::Name,
            },
        ],
    }
}

/// Un diagnóstico con todos sus campos puestos.
fn full_diagnosis() -> Diagnosis {
    let sublayer = SubLayerSummary {
        key: key(2),
        name: "amwall".into(),
        weight: 0xFFFE,
        provider_key: Some(key(1)),
    };
    Diagnosis {
        program: Program {
            nt_path: Some(JAVA.into()),
            path: Some(r"C:\Program Files\Java\jdk-21\bin\java.exe".into()),
            exe_name: Some("java.exe".into()),
            name: Some("Java(TM) Platform SE binary".into()),
            identity: Some(IdentityStatus::Known(ProgramIdentity {
                version: Some(VersionInfo {
                    company: Some("Oracle Corporation".into()),
                    ..VersionInfo::default()
                }),
                signature: Signature::Valid {
                    signer: Some("Oracle America, Inc.".into()),
                    source: SignatureSource::Embedded,
                },
            })),
            package_sid: None,
        },
        verdict: Verdict::Blocked,
        connection: Some(Connection {
            time: UtcTime(u64::MAX),
            direction: Some(Direction::Other(7)),
            ip_protocol: Some(6),
            local_addr: Some("2001:db8::1".parse().unwrap()),
            local_port: Some(50_000),
            remote_addr: Some("192.0.2.1".parse().unwrap()),
            remote_port: Some(443),
        }),
        query: Some(Query::outbound_tcp(JAVA)),
        filter_id: Some(90_255),
        layer: Some(LayerSummary {
            layer_id: 48,
            key: key(3),
            name: "ALE_AUTH_CONNECT_V4".into(),
            discard: false,
        }),
        filter: Some(FilterSummary {
            filter_id: 90_255,
            key: key(4),
            name: "Block".into(),
            description: String::new(),
            action: "FWP_ACTION_BLOCK".into(),
            callout_key: Some(key(5)),
            flags: "PERSISTENT".into(),
            weight_range: 0,
            effective_weight: u64::MAX,
            persistent: true,
            boot_time: false,
            disabled: false,
            conditions: conditions(),
        }),
        sublayer: Some(sublayer.clone()),
        provider: Some(ProviderSummary {
            key: key(1),
            name: "amwall".into(),
            description: "amwall".into(),
            service_name: None,
            persistent: true,
            from_sublayer: false,
        }),
        strength: Some(BlockStrength::Hard),
        arbitration: Some(Arbitration {
            weight: 0xFFFE,
            heavier: vec![sublayer],
            top_windows: None,
            rewall_weight: 0xFFFF,
            rewall: RewallPosition::Above,
        }),
        owner: Some(owner()),
        others: Some(OthersAllowed {
            permits: 3,
            programs: 2,
            examples: vec!["curl.exe".into()],
            own: 0,
        }),
        simulation: vec![LayerSimulation {
            layer: key(3),
            layer_name: "ALE_AUTH_CONNECT_V4".into(),
            verdict: Verdict::Depends,
            decided_by: Some(filter_ref()),
            sublayers: vec![SubLayerResult {
                key: key(2),
                name: "amwall".into(),
                weight: None,
                decision: SubLayerDecision::Block { hard: true },
                filter: Some(filter_ref()),
                doubtful_before: 1,
            }],
            overridden: vec![filter_ref()],
            overridden_count: 1,
            exceptions: vec![ExceptionGroup {
                reason: ExceptionReason::Unknown {
                    fields: vec!["IP_REMOTE_ADDRESS".into()],
                },
                verdict: Verdict::Permitted,
                count: 1,
                examples: vec![filter_ref()],
            }],
        }],
        case: Some(Case::Orphan),
        actions: vec![
            Action::HardPermit {
                app_id: JAVA.into(),
                overrides: OwnerName::Known(KnownName::WindowsFirewall),
            },
            Action::Retry,
        ],
        notes: vec![
            Note::PersistentOrphan,
            Note::PermitLetterCase {
                filter_id: 1,
                filter_name: "Allow".into(),
                owner: OwnerName::Given("amwall".into()),
                letter: 'ñ',
                more: 0,
            },
        ],
    }
}

fn entry(id: u64) -> BlockEntry {
    BlockEntry {
        id: BlockId(id),
        diagnosis: full_diagnosis(),
        count: 1_000,
        first_seen: UtcTime(1),
        last_seen: UtcTime(2),
        muted: id.is_multiple_of(2),
    }
}

fn addr(text: &str) -> IpAddr {
    text.parse().unwrap()
}
