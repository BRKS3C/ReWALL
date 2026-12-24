//! El JSON que lee una persona o un script (`rewall why --json`): el diagnóstico con sus textos ya
//! redactados en un idioma.
//!
//! No es el JSON que viaja por el named pipe: ese es el de `serde` del propio [`Diagnosis`], que
//! lleva las notas, los motivos y los nombres como datos, porque el servicio no sabe el idioma del
//! usuario, y se puede volver a leer. Aquí esos campos son texto; los demás son los mismos y van
//! en el mismo orden.

use rewall_model::{
    Key, Lang, ProgramIdentity, ServiceState, Signature, SignatureSource, VersionInfo,
};
use serde::Serialize;

use crate::diagnosis::{
    Action, Arbitration, BlockStrength, Case, CategorySource, Connection, Diagnosis, Evidence,
    FilterSummary, IdentityStatus, InstallState, LayerSimulation, LayerSummary, OthersAllowed,
    OwnerCategory, OwnerStatus, ProductKind, Program, ProviderSummary, SubLayerSummary, Verdict,
};
use crate::query::Query;
use crate::status::{
    EventCollection, HistoryStatus, ProviderStatus, StateSource, StatusReport, SubLayerStatus,
    WeightTie,
};
use crate::text::json_for_terminal;
use crate::texts::notes::note;
use crate::texts::status::history_problem;

/// El diagnóstico como JSON legible (con sangría) y con los textos en el idioma `lang`, sin salto
/// de línea al final. Los caracteres que podrían engañar a una consola van escapados
/// ([`json_for_terminal`]): se lee igual.
pub fn render_json(diagnosis: &Diagnosis, lang: Lang) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&DiagnosisJson::new(diagnosis, lang))
        .map(|json| json_for_terminal(&json))
}

/// Un [`Diagnosis`] con los textos redactados, para escribirlo como JSON.
#[derive(Debug, Serialize)]
pub struct DiagnosisJson<'a> {
    program: ProgramJson<'a>,
    verdict: Verdict,
    connection: &'a Option<Connection>,
    query: &'a Option<Query>,
    filter_id: Option<u64>,
    layer: &'a Option<LayerSummary>,
    filter: &'a Option<FilterSummary>,
    sublayer: &'a Option<SubLayerSummary>,
    provider: &'a Option<ProviderSummary>,
    strength: Option<BlockStrength>,
    arbitration: &'a Option<Arbitration>,
    owner: Option<OwnerJson<'a>>,
    others: &'a Option<OthersAllowed>,
    simulation: &'a [LayerSimulation],
    case: Option<Case>,
    actions: Vec<ActionJson<'a>>,
    notes: Vec<String>,
}

impl<'a> DiagnosisJson<'a> {
    pub fn new(diagnosis: &'a Diagnosis, lang: Lang) -> Self {
        // Campo a campo, para que uno nuevo no se quede fuera sin que avise el compilador.
        let Diagnosis {
            program,
            verdict,
            connection,
            query,
            filter_id,
            layer,
            filter,
            sublayer,
            provider,
            strength,
            arbitration,
            owner,
            others,
            simulation,
            case,
            actions,
            notes,
        } = diagnosis;
        Self {
            program: ProgramJson::new(program, lang),
            verdict: *verdict,
            connection,
            query,
            filter_id: *filter_id,
            layer,
            filter,
            sublayer,
            provider,
            strength: *strength,
            arbitration,
            owner: owner.as_ref().map(|o| OwnerJson::new(o, lang)),
            others,
            simulation,
            case: *case,
            actions: actions.iter().map(|a| ActionJson::new(a, lang)).collect(),
            notes: notes.iter().map(|n| note(lang, n)).collect(),
        }
    }

    /// Añade las notas de quien lo enseña, ya en su idioma, detrás de las del diagnóstico
    /// (como [`crate::TextOptions::extra_notes`]).
    pub fn with_notes(mut self, notes: &[String]) -> Self {
        self.notes.extend_from_slice(notes);
        self
    }
}

#[derive(Debug, Serialize)]
struct ProgramJson<'a> {
    nt_path: &'a Option<String>,
    path: &'a Option<String>,
    exe_name: &'a Option<String>,
    name: &'a Option<String>,
    identity: Option<IdentityJson<'a>>,
    package_sid: &'a Option<String>,
}

impl<'a> ProgramJson<'a> {
    fn new(program: &'a Program, lang: Lang) -> Self {
        let Program {
            nt_path,
            path,
            exe_name,
            name,
            identity,
            package_sid,
        } = program;
        Self {
            nt_path,
            path,
            exe_name,
            name,
            identity: identity.as_ref().map(|i| IdentityJson::new(i, lang)),
            package_sid,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum IdentityJson<'a> {
    Known {
        version: &'a Option<VersionInfo>,
        signature: SignatureJson<'a>,
    },
    Missing,
    Unknown {
        reason: String,
    },
}

impl<'a> IdentityJson<'a> {
    fn new(identity: &'a IdentityStatus, lang: Lang) -> Self {
        match identity {
            IdentityStatus::Known(ProgramIdentity { version, signature }) => Self::Known {
                version,
                signature: SignatureJson::new(signature, lang),
            },
            IdentityStatus::Missing => Self::Missing,
            IdentityStatus::Unknown { reason } => Self::Unknown {
                reason: reason.text(lang),
            },
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum SignatureJson<'a> {
    Valid {
        signer: &'a Option<String>,
        source: SignatureSource,
    },
    Invalid {
        signer: &'a Option<String>,
        source: SignatureSource,
        reason: String,
    },
    Unsigned {
        catalog_checked: bool,
    },
    Unknown {
        reason: String,
    },
}

impl<'a> SignatureJson<'a> {
    fn new(signature: &'a Signature, lang: Lang) -> Self {
        match signature {
            Signature::Valid { signer, source } => Self::Valid {
                signer,
                source: *source,
            },
            Signature::Invalid {
                signer,
                source,
                reason,
            } => Self::Invalid {
                signer,
                source: *source,
                reason: reason.text(lang),
            },
            Signature::Unsigned { catalog_checked } => Self::Unsigned {
                catalog_checked: *catalog_checked,
            },
            Signature::Unknown { reason } => Self::Unknown {
                reason: reason.text(lang),
            },
        }
    }
}

#[derive(Debug, Serialize)]
struct OwnerJson<'a> {
    name: &'a str,
    category: OwnerCategory,
    kind: Option<ProductKind>,
    identified_by: &'a CategorySource,
    state: InstallState,
    evidence: Vec<EvidenceJson<'a>>,
}

impl<'a> OwnerJson<'a> {
    fn new(owner: &'a OwnerStatus, lang: Lang) -> Self {
        let OwnerStatus {
            name,
            category,
            kind,
            identified_by,
            state,
            evidence,
        } = owner;
        Self {
            name: name.text(lang),
            category: *category,
            kind: *kind,
            identified_by,
            state: *state,
            evidence: evidence
                .iter()
                .map(|e| EvidenceJson::new(e, lang))
                .collect(),
        }
    }
}

/// Una prueba: tal cual, o con su error como texto.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum EvidenceJson<'a> {
    Same(&'a Evidence),
    Failed(FailedEvidence<'a>),
}

/// Las de [`Evidence`] que llevan un error.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum FailedEvidence<'a> {
    ServiceUnchecked {
        name: &'a str,
        error: String,
    },
    Program {
        nt_path: &'a str,
        path: &'a Option<String>,
        exists: Option<bool>,
        folder: &'a Option<String>,
        folder_exists: Option<bool>,
        error: String,
    },
    UninstallUnchecked {
        error: String,
    },
    KnownService {
        name: &'a str,
        state: Option<ServiceState>,
        error: String,
    },
    KnownProgram {
        path: &'a str,
        exists: Option<bool>,
        folder: &'a Option<String>,
        folder_exists: Option<bool>,
        error: String,
    },
}

impl<'a> EvidenceJson<'a> {
    fn new(evidence: &'a Evidence, lang: Lang) -> Self {
        Self::Failed(match evidence {
            Evidence::ServiceUnchecked { name, error } => FailedEvidence::ServiceUnchecked {
                name,
                error: error.text(lang),
            },
            Evidence::Program {
                nt_path,
                path,
                exists,
                folder,
                folder_exists,
                error: Some(error),
            } => FailedEvidence::Program {
                nt_path,
                path,
                exists: *exists,
                folder,
                folder_exists: *folder_exists,
                error: error.text(lang),
            },
            Evidence::UninstallUnchecked { error } => FailedEvidence::UninstallUnchecked {
                error: error.text(lang),
            },
            Evidence::KnownService {
                name,
                state,
                error: Some(error),
            } => FailedEvidence::KnownService {
                name,
                state: *state,
                error: error.text(lang),
            },
            Evidence::KnownProgram {
                path,
                exists,
                folder,
                folder_exists,
                error: Some(error),
            } => FailedEvidence::KnownProgram {
                path,
                exists: *exists,
                folder,
                folder_exists: *folder_exists,
                error: error.text(lang),
            },
            Evidence::OwnProvider
            | Evidence::TestObjects
            | Evidence::BuiltIn
            | Evidence::NoServiceDeclared
            | Evidence::Service { .. }
            | Evidence::Program { error: None, .. }
            | Evidence::MoreProgramsUnchecked { .. }
            | Evidence::UninstallEntry { .. }
            | Evidence::NoUninstallEntry
            | Evidence::KnownService { error: None, .. }
            | Evidence::KnownProgram { error: None, .. } => return Self::Same(evidence),
        })
    }
}

/// Una acción: tal cual, o con el nombre del dueño como texto.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum ActionJson<'a> {
    Same(&'a Action),
    Named(NamedAction<'a>),
}

/// Las de [`Action`] que nombran al dueño.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum NamedAction<'a> {
    HardPermit { app_id: &'a str, overrides: &'a str },
    AskOwner { owner_name: &'a str },
}

impl<'a> ActionJson<'a> {
    fn new(action: &'a Action, lang: Lang) -> Self {
        Self::Named(match action {
            Action::HardPermit { app_id, overrides } => NamedAction::HardPermit {
                app_id,
                overrides: overrides.text(lang),
            },
            Action::AskOwner { owner_name } => NamedAction::AskOwner {
                owner_name: owner_name.text(lang),
            },
            Action::DeleteProviderObjects { .. }
            | Action::DeleteFilter { .. }
            | Action::ChangeFirewallRule { .. }
            | Action::EditRewallRule { .. }
            | Action::Retry => return Self::Same(action),
        })
    }
}

/// Un [`StatusReport`] con los textos redactados (`rewall status --json`): los de los dueños y el
/// motivo de no saber si WFP registra los descartes.
#[derive(Debug, Serialize)]
pub(crate) struct StatusJson<'a> {
    source: &'a StateSource,
    sublayers: Vec<SubLayerStatusJson<'a>>,
    providers: Vec<ProviderStatusJson<'a>>,
    ties: &'a [WeightTie],
    top_windows_weight: Option<u16>,
    events: Option<EventCollectionJson<'a>>,
    /// Solo si se le ha preguntado al servicio.
    #[serde(skip_serializing_if = "Option::is_none")]
    history: Option<HistoryStatusJson>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    ui_unheld: bool,
    unchecked_owners: usize,
    uncached_answers: usize,
}

impl<'a> StatusJson<'a> {
    pub(crate) fn new(report: &'a StatusReport, lang: Lang) -> Self {
        let StatusReport {
            source,
            sublayers,
            providers,
            ties,
            top_windows_weight,
            events,
            history,
            ui_unheld,
            unchecked_owners,
            uncached_answers,
        } = report;
        Self {
            source,
            sublayers: sublayers
                .iter()
                .map(|s| SubLayerStatusJson::new(s, lang))
                .collect(),
            providers: providers
                .iter()
                .map(|p| ProviderStatusJson::new(p, lang))
                .collect(),
            ties,
            top_windows_weight: *top_windows_weight,
            events: events.as_ref().map(|e| EventCollectionJson::new(e, lang)),
            history: history.as_ref().map(|h| HistoryStatusJson::new(h, lang)),
            ui_unheld: *ui_unheld,
            unchecked_owners: *unchecked_owners,
            uncached_answers: *uncached_answers,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum EventCollectionJson<'a> {
    On { keywords: &'a [String] },
    Off,
    Unknown { reason: String },
    NotChecked,
}

impl<'a> EventCollectionJson<'a> {
    fn new(events: &'a EventCollection, lang: Lang) -> Self {
        match events {
            EventCollection::On { keywords } => Self::On { keywords },
            EventCollection::Off => Self::Off,
            EventCollection::Unknown { reason } => Self::Unknown {
                reason: reason.text(lang),
            },
            EventCollection::NotChecked => Self::NotChecked,
        }
    }
}

#[derive(Debug, Serialize)]
struct HistoryStatusJson {
    /// Si se guarda en el disco.
    saved: bool,
    /// Por qué no.
    problem: Option<String>,
    damaged: u64,
    lost: u64,
}

impl HistoryStatusJson {
    fn new(history: &HistoryStatus, lang: Lang) -> Self {
        let HistoryStatus {
            problem,
            damaged,
            lost,
        } = history;
        Self {
            saved: problem.is_none(),
            problem: problem
                .as_ref()
                .map(|problem| history_problem(lang, problem)),
            damaged: *damaged,
            lost: *lost,
        }
    }
}

#[derive(Debug, Serialize)]
struct ProviderStatusJson<'a> {
    key: &'a Key,
    name: &'a str,
    service_name: &'a Option<String>,
    filters: usize,
    persistent_filters: usize,
    sublayers: &'a [Key],
    top_weight: Option<u16>,
    owner: OwnerJson<'a>,
    orphan: bool,
}

impl<'a> ProviderStatusJson<'a> {
    fn new(provider: &'a ProviderStatus, lang: Lang) -> Self {
        let ProviderStatus {
            key,
            name,
            service_name,
            filters,
            persistent_filters,
            sublayers,
            top_weight,
            owner,
            orphan,
        } = provider;
        Self {
            key,
            name,
            service_name,
            filters: *filters,
            persistent_filters: *persistent_filters,
            sublayers,
            top_weight: *top_weight,
            owner: OwnerJson::new(owner, lang),
            orphan: *orphan,
        }
    }
}

#[derive(Debug, Serialize)]
struct SubLayerStatusJson<'a> {
    key: &'a Key,
    name: &'a str,
    weight: u16,
    provider_key: &'a Option<Key>,
    filters: usize,
    owner: OwnerJson<'a>,
    windows: bool,
    above_windows: bool,
    orphan: bool,
}

impl<'a> SubLayerStatusJson<'a> {
    fn new(sublayer: &'a SubLayerStatus, lang: Lang) -> Self {
        let SubLayerStatus {
            key,
            name,
            weight,
            provider_key,
            filters,
            owner,
            windows,
            above_windows,
            orphan,
        } = sublayer;
        Self {
            key,
            name,
            weight: *weight,
            provider_key,
            filters: *filters,
            owner: OwnerJson::new(owner, lang),
            windows: *windows,
            above_windows: *above_windows,
            orphan: *orphan,
        }
    }
}
