//! La CLI `rewall` (prompt 13) sobre el caso real: el fixture del 2026-12-18 con amwall
//! instalado, con `--state` y el PC falso de `diag_amwall` (amwall desinstalado; `java.exe` y
//! `curl.exe` en su sitio). Lo que esperan sale del prompt 13 y de `PLANS.md` ("CLI (fase 1)",
//! "Salida" y R07–R10), no del código:
//!
//! - `why java.exe` y `why curl.exe`: golden de texto (`tests/golden/cli/`).
//! - `status`: golden; amwall huérfano con 472 filtros y su subcapa `0xFFFE` por encima de las
//!   de Windows.
//! - `--json` se lee de vuelta; un programa ambiguo pide la ruta (código 5) y uno que no existe
//!   da el código 4; sin administrador ni `--state`, el código 3.
//! - `why --last` y `why --watch` con eventos falsos: el ruido aparte y Ctrl+C cancela la
//!   suscripción.

use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use rewall_cli::{EventSource, Next, ServiceError, System, SystemError, exit, run};
use rewall_diag::{Case, StatusReport, Verdict};
use rewall_ipc::{BlockEntry, HistoryPage, QueryRequest, Refusal, Response};
use rewall_model::{
    Direction, EventCollectionStatus, FileStamp, KnownFolder, Lang, NetEvent, ProbeError,
    ProbeReason, ProbeSubject, ProgramIdentity, ServiceState, SnapshotParts, SystemProbe,
    UninstallEntry, UtcTime, WfpSnapshot, wellknown,
};
use rewall_service::setup::{Failure, SetupError};

use crate::cli_json;
use crate::diag_amwall::{AfterUninstall, FIXTURE, JAVA_NT, SNAP, event};
use crate::golden::assert_golden;

/// El fixture, relativo a la carpeta `tests/` (donde `cargo test` ejecuta los tests): así la
/// orden que sale en el texto no lleva la ruta de este PC.
pub(crate) const STATE: &str = "fixtures/wfp/2026-12-18-amwall/state.xml";

/// El PC falso: el de `diag_amwall`, con un `PATH` en el que están `curl.exe` de Windows y
/// `java.exe`, sin "App Paths" y, si `elevated`, con WFP (el estado del fixture), los eventos
/// del registro `events` y una suscripción que da `watch` y después "pulsa" Ctrl+C. Windows está en
/// `lang`, o en español si no se dice.
#[derive(Default)]
pub(crate) struct FakeSystem {
    pub(crate) lang: Option<Lang>,
    pub(crate) probe: CountingProbe,
    pub(crate) elevated: bool,
    pub(crate) events: Vec<NetEvent>,
    pub(crate) watch: RefCell<Vec<NetEvent>>,
    pub(crate) collecting: Option<bool>,
    pub(crate) keywords: u32,
    /// Lo que falla al leer el estado de WFP.
    pub(crate) wfp_fails: Option<SystemError>,
    /// Lo que falla al preguntar si WFP registra los descartes.
    pub(crate) collection_fails: Option<SystemError>,
    /// Los eventos que dice haber perdido la suscripción.
    pub(crate) lost: u64,
    pub(crate) interrupted: Rc<Cell<bool>>,
    pub(crate) unsubscribed: Rc<Cell<bool>>,
    /// Lo que se ha leído de WFP, en orden.
    pub(crate) reads: RefCell<Vec<&'static str>>,
    /// Lo que se ha hecho con el servicio, en orden.
    pub(crate) service: RefCell<Vec<&'static str>>,
    pub(crate) service_installed: bool,
    /// Lo que falla la próxima vez que se instale o se quite.
    pub(crate) service_fails: RefCell<Option<SetupError>>,
    /// El servicio en marcha; sin él, no lo está.
    pub(crate) served: Option<Served>,
    /// El `PATH`; sin él, el de siempre.
    pub(crate) path_var: Option<OsString>,
    /// Las rutas de "App Paths".
    pub(crate) app_paths: Vec<PathBuf>,
    /// Toda ruta de `C:` existe: hay un señuelo donde se mire.
    pub(crate) every_file_exists: bool,
    /// Las primeras fotos de WFP que se leen, en orden; después, la del fixture.
    pub(crate) first_snapshots: RefCell<Vec<WfpSnapshot>>,
}

/// Un servicio falso: contesta con esto.
#[derive(Default)]
pub(crate) struct Served {
    /// Del `id` más alto al más bajo.
    pub(crate) history: Vec<BlockEntry>,
    /// Cuántas entradas da cada página; 0, todas.
    pub(crate) page: usize,
    pub(crate) status: Option<StatusReport>,
    pub(crate) refuse: Option<Refusal>,
    /// No se puede hablar con él, por esto.
    pub(crate) failed: Option<String>,
    /// Lo que se le ha preguntado.
    pub(crate) asked: RefCell<Vec<QueryRequest>>,
}

impl Served {
    fn answer(&self, query: &QueryRequest) -> Result<Response, ServiceError> {
        self.asked.borrow_mut().push(query.clone());
        if let Some(reason) = &self.failed {
            return Err(ServiceError::Failed(reason.clone()));
        }
        if let Some(refusal) = &self.refuse {
            return Ok(Response::Refused(refusal.clone()));
        }
        Ok(match query {
            QueryRequest::Status => match &self.status {
                Some(status) => Response::Status(Box::new(status.clone())),
                None => Response::Refused(Refusal::Failed),
            },
            QueryRequest::History { from, .. } => {
                let mut rest = self
                    .history
                    .iter()
                    .filter(|entry| from.is_none_or(|from| entry.id <= from));
                let size = if self.page == 0 {
                    usize::MAX
                } else {
                    self.page
                };
                let entries: Vec<BlockEntry> = rest.by_ref().take(size).cloned().collect();
                Response::History(HistoryPage {
                    entries,
                    next: rest.next().map(|entry| entry.id),
                    skipped: 0,
                })
            }
            // Como el de verdad: sin la ruta normal ni la identidad, que las pone el cliente.
            QueryRequest::Explain(request) => {
                let mut diagnosis =
                    rewall_diag::explain_program(&SNAP, &request.to_query(), &AfterUninstall);
                diagnosis.program.path = None;
                diagnosis.program.identity = None;
                Response::Explanation(Box::new(diagnosis))
            }
            QueryRequest::Subscribe => Response::Subscribed,
        })
    }
}

impl FakeSystem {
    pub(crate) fn admin() -> Self {
        Self {
            elevated: true,
            collecting: Some(true),
            ..Self::default()
        }
    }
}

/// El PC de `diag_amwall`, contando las lecturas de "Programas instalados" (las más caras: se
/// recorre el registro).
#[derive(Default)]
pub(crate) struct CountingProbe {
    uninstall_reads: Cell<usize>,
    /// Archivos de los que no se sabe si existen: tras un enlace.
    unknowable: Vec<PathBuf>,
    /// Cuándo se creó o cambió lo que hay ahora en cada ruta; sin ella, no se sabe de ningún
    /// cambio.
    changed: Option<UtcTime>,
}

impl SystemProbe for CountingProbe {
    fn file_stamp(&self, _: &std::path::Path) -> Result<Option<FileStamp>, ProbeError> {
        Ok(self.changed.map(|time| FileStamp {
            volume: 1,
            id: 1,
            size: 1,
            created: time,
            changed: time,
        }))
    }
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        if self.unknowable.iter().any(|p| p == path) {
            return Err(ProbeError {
                what: ProbeSubject::Exists {
                    path: path.display().to_string(),
                },
                reason: ProbeReason::Link,
            });
        }
        AfterUninstall.file_exists(path)
    }
    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        AfterUninstall.nt_to_dos_path(nt_path)
    }
    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        AfterUninstall.service_state(name)
    }
    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        self.uninstall_reads.set(self.uninstall_reads.get() + 1);
        AfterUninstall.uninstall_entries()
    }
    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        AfterUninstall.known_folder(folder)
    }
    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        AfterUninstall.program_identity(path)
    }
}

/// La suscripción falsa: da sus eventos y, cuando se acaban, "pulsa" Ctrl+C.
struct FakeEvents {
    queue: Vec<NetEvent>,
    lost: u64,
    interrupted: Rc<Cell<bool>>,
    unsubscribed: Rc<Cell<bool>>,
}

impl EventSource for FakeEvents {
    fn next(&mut self, _timeout: Duration) -> Next {
        if self.queue.is_empty() {
            self.interrupted.set(true);
            Next::Timeout
        } else {
            Next::Event(Box::new(self.queue.remove(0)))
        }
    }

    fn lost(&self) -> u64 {
        self.lost
    }
}

impl Drop for FakeEvents {
    fn drop(&mut self) {
        self.unsubscribed.set(true);
    }
}

impl System for FakeSystem {
    fn ask_service(&self, query: &QueryRequest) -> Result<Response, ServiceError> {
        match &self.served {
            Some(served) => served.answer(query),
            None => Err(ServiceError::NotRunning),
        }
    }

    fn lang(&self) -> Lang {
        self.lang.unwrap_or(Lang::Es)
    }

    fn probe(&self) -> &dyn SystemProbe {
        &self.probe
    }

    fn is_elevated(&self) -> bool {
        self.elevated
    }

    fn env_var(&self, name: &str) -> Option<OsString> {
        (name == "PATH").then(|| {
            self.path_var.clone().unwrap_or_else(|| {
                OsString::from(r"C:\Windows\System32;C:\Windows;C:\Program Files\Java\jdk-21\bin")
            })
        })
    }

    fn current_dir(&self) -> Option<PathBuf> {
        Some(PathBuf::from(r"C:\Users\usuario"))
    }

    fn app_paths(&self, _exe_name: &str) -> Vec<PathBuf> {
        self.app_paths.clone()
    }

    /// `C:` es `\device\harddiskvolume2`, como en el fixture; solo si el archivo existe.
    fn dos_to_nt_path(&self, path: &Path) -> Option<String> {
        if !self.every_file_exists && !AfterUninstall.file_exists(path).ok()? {
            return None;
        }
        let text = path.to_string_lossy().to_lowercase();
        text.strip_prefix(r"c:\")
            .map(|rest| format!(r"\device\harddiskvolume2\{rest}"))
    }

    fn snapshot(&self) -> Result<WfpSnapshot, SystemError> {
        self.reads.borrow_mut().push("estado");
        if let Some(error) = &self.wfp_fails {
            Err(error.clone())
        } else if self.elevated {
            let mut first = self.first_snapshots.borrow_mut();
            if first.is_empty() {
                Ok(SNAP.clone())
            } else {
                Ok(first.remove(0))
            }
        } else {
            Err(SystemError::AccessDenied)
        }
    }

    fn event_collection(&self) -> Result<EventCollectionStatus, SystemError> {
        if let Some(error) = &self.collection_fails {
            return Err(error.clone());
        }
        Ok(EventCollectionStatus {
            collect_net_events: self.collecting.map(u32::from),
            keywords: Some(self.keywords),
        })
    }

    fn net_events(&self) -> Result<Vec<NetEvent>, SystemError> {
        self.reads.borrow_mut().push("descartes");
        if self.elevated {
            Ok(self.events.clone())
        } else {
            Err(SystemError::AccessDenied)
        }
    }

    fn subscribe(&self) -> Result<Box<dyn EventSource>, SystemError> {
        Ok(Box::new(FakeEvents {
            queue: self.watch.take(),
            lost: self.lost,
            interrupted: Rc::clone(&self.interrupted),
            unsubscribed: Rc::clone(&self.unsubscribed),
        }))
    }

    fn install_service(&self) -> Result<PathBuf, Failure> {
        self.service.borrow_mut().push("instalar");
        match self.service_fails.take() {
            Some(why) => Err(why.into()),
            None => Ok(PathBuf::from(r"C:\Program Files\ReWALL")),
        }
    }

    fn uninstall_service(&self) -> Result<Option<PathBuf>, Failure> {
        self.service.borrow_mut().push("quitar");
        match self.service_fails.take() {
            Some(why) => Err(why.into()),
            None => Ok(self
                .service_installed
                .then(|| PathBuf::from(r"C:\Program Files\ReWALL"))),
        }
    }

    fn watch_interrupt(&self) -> bool {
        true
    }

    fn interrupted(&self) -> bool {
        self.interrupted.get()
    }
}

/// Lo que da una ejecución: el código de salida y las dos salidas.
pub(crate) struct Outcome {
    pub(crate) code: u8,
    pub(crate) out: String,
    pub(crate) err: String,
}

pub(crate) fn rewall(sys: &dyn System, args: &[&str]) -> Outcome {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run(args.iter().map(OsString::from), &mut out, &mut err, sys);
    Outcome {
        code,
        out: String::from_utf8(out).expect("la salida es UTF-8"),
        err: String::from_utf8(err).expect("los errores son UTF-8"),
    }
}

pub(crate) fn flat(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn el_fixture_se_lee_desde_la_ruta_relativa() {
    assert!(
        Path::new(STATE).exists(),
        "cargo test ejecuta en tests/: {FIXTURE}"
    );
}

#[test]
fn why_java_con_state_explica_el_resto_de_amwall() {
    let r = rewall(
        &FakeSystem::default(),
        &["why", "java.exe", "--state", STATE],
    );
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.err.is_empty(), "{}", r.err);
    let text = flat(&r.out);
    assert!(text.contains("(java.exe) no tiene internet"), "{}", r.out);
    assert!(text.contains("«amwall default-catch-all»"), "{}", r.out);
    assert!(text.contains("que NO está instalado"), "{}", r.out);
    assert!(
        text.contains(&format!(
            "Ver los detalles: rewall why java.exe --state {STATE} --details"
        )),
        "{}",
        r.out
    );
    assert!(text.contains("se ha comprobado en este PC"), "{}", r.out);
    assert_golden("cli/why-java.txt", &r.out);
}

#[test]
fn why_curl_con_state_tiene_paso_por_su_permiso_de_amwall() {
    let r = rewall(
        &FakeSystem::default(),
        &["why", "curl.exe", "--state", STATE],
    );
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let text = flat(&r.out);
    assert!(text.contains("tiene internet"), "{}", r.out);
    assert!(text.contains("«Allow curl.exe»"), "{}", r.out);
    // El del PATH es el de Windows; el de Git, que también está en las reglas, se cita.
    assert!(text.contains(r"C:\Windows\System32\curl.exe"), "{}", r.out);
    assert!(text.contains(r"git\ucrt64\bin\curl.exe"), "{}", r.out);
    assert_golden("cli/why-curl.txt", &r.out);
}

#[test]
fn why_java_json_se_lee_de_vuelta() {
    let r = rewall(
        &FakeSystem::default(),
        &["why", "java", "--json", "--state", STATE],
    );
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let d = cli_json::diagnosis(serde_json::from_str(&r.out).expect("el JSON se lee"));
    assert_eq!(d.verdict, Verdict::Blocked);
    assert_eq!(d.case, Some(Case::Orphan));
    assert_eq!(d.program.nt_path.as_deref(), Some(JAVA_NT));
    assert_eq!(d.filter.as_ref().map(|f| f.filter_id), Some(90255));
}

#[test]
fn why_con_destino_y_protocolo() {
    let r = rewall(
        &FakeSystem::default(),
        &[
            "why",
            "java",
            "--to",
            "192.0.2.1:53",
            "--udp",
            "--json",
            "--state",
            STATE,
        ],
    );
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let d = cli_json::diagnosis(serde_json::from_str(&r.out).expect("el JSON se lee"));
    let q = d.query.expect("consulta");
    assert_eq!(q.ip_protocol, Some(17));
    assert_eq!(q.remote_addr, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(q.remote_port, Some(53));
}

#[test]
fn status_con_state_destaca_a_amwall_huerfano() {
    let r = rewall(&FakeSystem::default(), &["status", "--state", STATE]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let text = flat(&r.out);
    assert!(text.contains("Hay 1 proveedor huérfano"), "{}", r.out);
    assert!(
        text.contains(
            "amwall (cortafuegos): 472 filtros (456 persistentes) en la subcapa «amwall \
             sublayer», de peso 0xFFFE, por encima de todas las de Windows"
        ),
        "{}",
        r.out
    );
    assert!(text.contains("NO está instalado"), "{}", r.out);
    // La subcapa de amwall: la primera fila de la tabla, marcada como huérfana.
    let header = r
        .out
        .lines()
        .position(|l| l.trim_start().starts_with("Peso"))
        .expect("cabecera de la tabla de subcapas");
    let first_row = r.out.lines().nth(header + 1).expect("primera fila");
    assert!(
        first_row.trim_start().starts_with("! 0xFFFE"),
        "{first_row}"
    );
    assert!(first_row.contains("472"), "{first_row}");
    assert!(first_row.contains("amwall sublayer"), "{first_row}");
    assert!(first_row.contains("amwall: NO instalado"), "{first_row}");
    assert_golden("cli/status.txt", &r.out);
}

#[test]
fn status_json_se_lee_de_vuelta() {
    let r = rewall(
        &FakeSystem::default(),
        &["status", "--json", "--state", STATE],
    );
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let report = cli_json::status(serde_json::from_str(&r.out).expect("el JSON se lee"));
    let amwall = report
        .providers
        .iter()
        .find(|p| p.name == "amwall")
        .expect("amwall");
    assert!(amwall.orphan);
    assert_eq!(amwall.filters, 472);
    assert_eq!(report.sublayers[0].weight, 0xFFFE);
    assert!(report.sublayers[0].above_windows);
}

#[test]
fn un_programa_ambiguo_pide_la_ruta() {
    // Dos chrome.exe en las reglas de amwall y ninguno en el PATH ni en App Paths.
    let r = rewall(
        &FakeSystem::default(),
        &["why", "chrome.exe", "--state", STATE],
    );
    assert_eq!(r.code, exit::AMBIGUOUS, "{}{}", r.out, r.err);
    assert!(r.out.is_empty(), "{}", r.out);
    assert!(
        r.err
            .contains("hay varios programas que se llaman chrome.exe"),
        "{}",
        r.err
    );
    assert!(
        r.err.contains(r"google\chrome\application\chrome.exe"),
        "{}",
        r.err
    );
    assert!(r.err.contains("chromium-1148"), "{}", r.err);
    assert!(r.err.contains("rewall why "), "{}", r.err);
}

#[test]
fn un_programa_que_no_existe() {
    let r = rewall(
        &FakeSystem::default(),
        &["why", "noexiste", "--state", STATE],
    );
    assert_eq!(r.code, exit::NOT_FOUND, "{}", r.err);
    assert!(r.out.is_empty());
    assert!(r.err.contains("noexiste.exe"), "{}", r.err);
    let r = rewall(
        &FakeSystem::default(),
        &["why", r"C:\no\existe.exe", "--state", STATE],
    );
    assert_eq!(r.code, exit::NOT_FOUND, "{}", r.err);
    assert!(r.err.contains("no existe en este PC"), "{}", r.err);
}

#[test]
fn una_ruta_nt_de_la_copia_se_usa_tal_cual() {
    let r = rewall(
        &FakeSystem::default(),
        &[
            "why",
            r"\device\harddiskvolume2\program files\git\ucrt64\bin\curl.exe",
            "--json",
            "--state",
            STATE,
        ],
    );
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let d = cli_json::diagnosis(serde_json::from_str(&r.out).expect("el JSON se lee"));
    assert_eq!(d.verdict, Verdict::Permitted);
}

/// Auditoría de la fase 1, X-e45e7450ad: la ruta que da el usuario (o `dos_to_nt_path`) deja la
/// `Ñ`, y el kernel la escribe `ñ` en el appId de sus descartes. Es el mismo programa: la nota
/// de sus descartes recientes los cuenta.
#[test]
fn los_descartes_recientes_cuentan_aunque_el_kernel_escriba_la_n_en_minuscula() {
    let mut drop = event(
        90255,
        wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Direction::Outbound,
    );
    drop.app_id = Some(r"\device\harddiskvolume2\carpeta ñandú\x.exe".into());
    let sys = FakeSystem {
        events: vec![drop],
        ..FakeSystem::admin()
    };
    let r = rewall(
        &sys,
        &["why", r"\device\harddiskvolume2\carpeta Ñandú\x.exe"],
    );
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(
        flat(&r.out).contains("En el registro de WFP hay 1 descarte reciente de este programa"),
        "{}",
        r.out
    );
}

#[test]
fn sin_administrador_ni_state_dice_como_ejecutarlo() {
    for args in [
        &["why", "java"][..],
        &["status"],
        &["why", "--last"],
        &["why", "--watch"],
    ] {
        let r = rewall(&FakeSystem::default(), args);
        assert_eq!(r.code, exit::NEEDS_ADMIN, "{args:?}");
        assert!(r.out.is_empty(), "{args:?}");
        assert!(r.err.contains("consola de administrador"), "{}", r.err);
        assert!(r.err.contains("--state"), "{}", r.err);
    }
}

#[test]
fn uso_incorrecto_y_ayuda() {
    let r = rewall(&FakeSystem::default(), &["why"]);
    assert_eq!(r.code, exit::USAGE);
    assert!(r.err.contains("falta el programa"), "{}", r.err);
    let r = rewall(&FakeSystem::default(), &["why", "--last", "--state", STATE]);
    assert_eq!(r.code, exit::USAGE);
    let r = rewall(&FakeSystem::default(), &["--help"]);
    assert_eq!(r.code, exit::OK);
    for text in [
        "Códigos de salida",
        "rewall why <programa>",
        "--state <state.xml>",
        "Ctrl+C",
    ] {
        assert!(
            r.out.contains(text),
            "falta «{text}» en la ayuda:\n{}",
            r.out
        );
    }
}

/// Un descarte de entrada sin programa: ruido.
pub(crate) fn inbound_noise() -> NetEvent {
    let mut e = event(
        90255,
        wellknown::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Direction::Inbound,
    );
    e.app_id = None;
    e
}

pub(crate) fn java_drop() -> NetEvent {
    event(
        90255,
        wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Direction::Outbound,
    )
}

#[test]
fn why_last_explica_lo_que_importa_y_aparta_el_ruido() {
    let sys = FakeSystem {
        events: vec![inbound_noise(), java_drop(), inbound_noise(), java_drop()],
        ..FakeSystem::admin()
    };
    let r = rewall(&sys, &["why", "--last"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let text = flat(&r.out);
    assert!(
        text.contains("2 descartes que importan y 2 descartes de ruido"),
        "{}",
        r.out
    );
    assert!(text.contains("── 2 descartes, el"), "{}", r.out);
    assert!(text.contains("«amwall default-catch-all»"), "{}", r.out);
    assert!(text.contains("Ocultos: 2 descartes de ruido"), "{}", r.out);
    assert!(!text.contains("Ruido, agrupado"), "{}", r.out);

    let r = rewall(&sys, &["why", "--last", "--details"]);
    assert!(flat(&r.out).contains("Ruido, agrupado"), "{}", r.out);
    assert!(
        flat(&r.out).contains("2 × de entrada y sin programa"),
        "{}",
        r.out
    );

    // Filtrado por un programa que no tiene descartes.
    let r = rewall(&sys, &["why", "--last", "curl"]);
    assert!(
        flat(&r.out).contains("Ningún descarte de curl que explicar"),
        "{}",
        r.out
    );

    let r = rewall(&sys, &["why", "--last", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&r.out).expect("el JSON se lee");
    assert_eq!(json["relevant"][0]["count"], 2);
    assert_eq!(json["noise"][0]["count"], 2);
    let d = cli_json::diagnosis(json["relevant"][0]["diagnosis"].clone());
    assert_eq!(d.case, Some(Case::Orphan));
}

#[test]
fn why_last_con_la_recogida_apagada() {
    struct Disabled(FakeSystem);
    // Solo cambia lo que dice el registro.
    impl System for Disabled {
        fn lang(&self) -> Lang {
            self.0.lang()
        }
        fn probe(&self) -> &dyn SystemProbe {
            self.0.probe()
        }
        fn is_elevated(&self) -> bool {
            true
        }
        fn env_var(&self, name: &str) -> Option<OsString> {
            self.0.env_var(name)
        }
        fn current_dir(&self) -> Option<PathBuf> {
            self.0.current_dir()
        }
        fn app_paths(&self, exe_name: &str) -> Vec<PathBuf> {
            self.0.app_paths(exe_name)
        }
        fn dos_to_nt_path(&self, path: &Path) -> Option<String> {
            self.0.dos_to_nt_path(path)
        }
        fn snapshot(&self) -> Result<WfpSnapshot, SystemError> {
            self.0.snapshot()
        }
        fn event_collection(&self) -> Result<EventCollectionStatus, SystemError> {
            self.0.event_collection()
        }
        fn net_events(&self) -> Result<Vec<NetEvent>, SystemError> {
            Err(SystemError::EventsDisabled)
        }
        fn subscribe(&self) -> Result<Box<dyn EventSource>, SystemError> {
            self.0.subscribe()
        }
        fn install_service(&self) -> Result<PathBuf, Failure> {
            self.0.install_service()
        }
        fn uninstall_service(&self) -> Result<Option<PathBuf>, Failure> {
            self.0.uninstall_service()
        }
        fn watch_interrupt(&self) -> bool {
            true
        }
        fn interrupted(&self) -> bool {
            self.0.interrupted()
        }
    }
    let r = rewall(&Disabled(FakeSystem::admin()), &["why", "--last"]);
    assert_eq!(r.code, exit::ERROR);
    assert!(
        r.err.contains("recogida de eventos está apagada"),
        "{}",
        r.err
    );
    assert!(
        r.err.contains("netsh wfp set options netevents=on"),
        "{}",
        r.err
    );
}

#[test]
fn why_watch_explica_cada_descarte_y_ctrl_c_cancela_la_suscripcion() {
    let sys = FakeSystem::admin();
    sys.watch.replace(vec![
        inbound_noise(),
        java_drop(),
        java_drop(),
        java_drop(),
        inbound_noise(),
    ]);
    let r = rewall(&sys, &["why", "--watch"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(sys.unsubscribed.get(), "la suscripción se canceló");
    let text = flat(&r.out);
    // El primero se explica entero; el segundo, en una línea (2 veces); el tercero, no.
    assert_eq!(text.matches("no tiene internet").count(), 1, "{}", r.out);
    assert!(
        text.contains("otra vez java.exe (2 descartes en total"),
        "{}",
        r.out
    );
    assert!(!text.contains("3 descartes en total"), "{}", r.out);
    assert!(!text.contains("Ruido"), "{}", r.out);
    let err = flat(&r.err);
    assert!(
        err.contains("Vigilando los descartes. Ctrl+C para salir."),
        "{}",
        r.err
    );
    assert!(
        err.contains("Suscripción cancelada. 3 descartes que importan y 2 descartes de ruido."),
        "{}",
        r.err
    );

    // Con --details, el ruido nuevo sale en una línea; filtrado por programa, solo java.
    let sys = FakeSystem::admin();
    sys.watch.replace(vec![inbound_noise(), java_drop()]);
    let r = rewall(&sys, &["why", "--watch", "--details"]);
    assert!(
        flat(&r.out).contains("Ruido: 1 × de entrada y sin programa"),
        "{}",
        r.out
    );
    let sys = FakeSystem::admin();
    sys.watch.replace(vec![java_drop()]);
    let r = rewall(&sys, &["why", "--watch", "curl"]);
    assert!(!r.out.contains("amwall"), "{}", r.out);
    assert!(sys.unsubscribed.get());

    // En JSON, un objeto por línea.
    let sys = FakeSystem::admin();
    sys.watch.replace(vec![java_drop(), java_drop()]);
    let r = rewall(&sys, &["why", "--watch", "--json"]);
    let lines: Vec<&str> = r.out.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.out);
    let first: serde_json::Value = serde_json::from_str(lines[0]).expect("JSON");
    let d = cli_json::diagnosis(first["diagnosis"].clone());
    assert_eq!(d.case, Some(Case::Orphan));
}

#[test]
fn status_en_vivo_dice_la_recogida_de_eventos() {
    let r = rewall(&FakeSystem::admin(), &["status"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.out.starts_with("Estado de WFP en este PC."), "{}", r.out);
    assert!(
        flat(&r.out).contains("Activa: WFP registra los descartes"),
        "{}",
        r.out
    );
    let sys = FakeSystem {
        collecting: Some(false),
        ..FakeSystem::admin()
    };
    let r = rewall(&sys, &["status"]);
    assert!(r.out.contains("APAGADA"), "{}", r.out);
}

/// Revisión de seguridad del prompt 13 (hallazgo 3): con `--watch`, un grupo nuevo no vuelve a
/// recorrer el registro. Si cada descarte a un destino distinto costara una lectura de
/// "Programas instalados", otra cuenta (P1) podría retrasar la vigilancia hasta que se perdieran
/// los descartes de otros programas.
#[test]
fn why_watch_no_repite_las_consultas_caras_en_cada_grupo() {
    let sys = FakeSystem::admin();
    let drops: Vec<NetEvent> = (0..40u16)
        .map(|i| {
            let mut e = java_drop();
            e.remote_port = Some(1000 + i);
            e
        })
        .collect();
    sys.watch.replace(drops);
    let r = rewall(&sys, &["why", "--watch", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.out.lines().count(), 40, "40 destinos, 40 grupos");
    assert!(
        sys.probe.uninstall_reads.get() <= 1,
        "«Programas instalados» se leyó {} veces",
        sys.probe.uninstall_reads.get()
    );
}

/// Auditoría de la fase 1, F-e51df0231a: con `appId` muy largos (un programa en una ruta de
/// decenas de miles de caracteres), la caché de `--watch` no pasa de su tope en bytes; lo que no
/// cabe se pregunta cada vez y se dice al final. Sin rutas así, no se dice nada.
#[test]
fn why_watch_dice_las_respuestas_que_no_caben_en_la_cache() {
    let sys = FakeSystem::admin();
    let long = "x".repeat(32 * 1024);
    let drops: Vec<NetEvent> = (0..250u16)
        .map(|i| {
            let mut e = java_drop();
            e.app_id = Some(format!(r"\device\harddiskvolume2\{i}\{long}.exe"));
            e
        })
        .collect();
    sys.watch.replace(drops);
    let r = rewall(&sys, &["why", "--watch", "--json"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_eq!(r.out.lines().count(), 250, "250 programas, 250 grupos");
    let err = flat(&r.err);
    assert!(
        err.contains("respuestas del sistema no cupieron en la caché y se preguntaron cada vez"),
        "{err}"
    );

    let sys = FakeSystem::admin();
    sys.watch.replace(vec![java_drop(), java_drop()]);
    let r = rewall(&sys, &["why", "--watch"]);
    assert!(
        !flat(&r.err).contains("no cupieron en la caché"),
        "{}",
        r.err
    );
}

/// Revisión de seguridad del prompt 13 (hallazgo 4): un programa elegido por su nombre solo
/// entre los descartes recientes (que provoca cualquiera) o las rutas de las reglas se dice, para
/// que el usuario compruebe la ruta antes de darle paso.
#[test]
fn un_programa_elegido_por_los_descartes_recientes_se_avisa() {
    let mut drop = java_drop();
    drop.app_id = Some(r"\device\harddiskvolume2\users\public\tool.exe".into());
    let sys = FakeSystem {
        events: vec![drop],
        ..FakeSystem::admin()
    };
    let r = rewall(&sys, &["why", "tool"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let text = flat(&r.out);
    assert!(text.contains(r"C:\users\public\tool.exe"), "{}", r.out);
    assert!(
        text.contains("Se eligió por su nombre entre los descartes recientes"),
        "{}",
        r.out
    );
    assert!(text.contains("comprueba que la ruta"), "{}", r.out);
    // Uno del PATH no lleva el aviso.
    let r = rewall(&FakeSystem::default(), &["why", "java", "--state", STATE]);
    assert!(
        !flat(&r.out).contains("Se eligió por su nombre"),
        "{}",
        r.out
    );
}

/// Un descarte de `java.exe` por un filtro que no está en la foto (caso G), a los `seconds`
/// segundos.
pub(crate) fn gone_drop(filter_id: u64, seconds: u64) -> NetEvent {
    let mut e = event(
        filter_id,
        wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Direction::Outbound,
    );
    e.time.0 += seconds * 10_000_000;
    e
}

/// Caso G (prompt 20): los descartes del mismo programa y destino por filtros dinámicos ya
/// cerrados salían en bloques iguales, uno por filtro. Salen en uno, que suma las veces y dice
/// cuántos filtros eran; el de un filtro que sigue existiendo, aparte.
#[test]
fn why_last_junta_los_bloques_de_filtros_que_ya_no_existen() {
    let sys = FakeSystem {
        events: vec![
            gone_drop(999_001, 1),
            java_drop(),
            gone_drop(999_002, 2),
            gone_drop(999_002, 3),
            gone_drop(999_003, 4),
        ],
        ..FakeSystem::admin()
    };
    let r = rewall(&sys, &["why", "--last"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let text = flat(&r.out);
    assert_eq!(text.matches("no tiene internet").count(), 2, "{}", r.out);
    assert!(text.contains("5 descartes que importan"), "{}", r.out);
    assert!(
        text.contains("── 4 descartes, del 2026-12-18 16:56:55 UTC al 2026-12-18 16:56:58 UTC ──"),
        "{}",
        r.out
    );
    assert!(
        text.contains(
            "Estos 4 descartes son de 3 filtros que ya no existen: aquí se explica el último."
        ),
        "{}",
        r.out
    );
    assert!(text.contains("identificador 999003"), "{}", r.out);
    assert!(text.contains("«amwall default-catch-all»"), "{}", r.out);

    let r = rewall(&sys, &["why", "--last", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&r.out).expect("el JSON se lee");
    let relevant = json["relevant"].as_array().expect("la lista");
    assert_eq!(relevant.len(), 2);
    assert_eq!(relevant[0]["count"], 4);
    assert_eq!(
        relevant[0]["gone_filters"],
        serde_json::json!({ "count": 3, "more": false })
    );
    let notes = relevant[0]["diagnosis"]["notes"].to_string();
    assert!(notes.contains("de 3 filtros que ya no existen"), "{notes}");
    assert_eq!(relevant[1]["count"], 1);
    assert_eq!(relevant[1]["gone_filters"], serde_json::Value::Null);

    // Con un solo filtro no hay nada que juntar.
    let sys = FakeSystem {
        events: vec![gone_drop(999_001, 1), gone_drop(999_001, 2)],
        ..FakeSystem::admin()
    };
    let r = rewall(&sys, &["why", "--last"]);
    let text = flat(&r.out);
    assert!(text.contains("── 2 descartes, del"), "{}", r.out);
    assert!(!text.contains("aquí se explica el último"), "{}", r.out);
}

/// Un filtro que no está en la foto ya no existe solo si la foto es posterior al descarte: si se
/// leyera antes, uno recién creado se daría por desaparecido y se juntaría con otros.
#[test]
fn why_last_lee_los_descartes_antes_que_el_estado() {
    let sys = FakeSystem {
        events: vec![java_drop()],
        ..FakeSystem::admin()
    };
    assert_eq!(rewall(&sys, &["why", "--last"]).code, exit::OK);
    assert_eq!(*sys.reads.borrow(), ["descartes", "estado"]);
}

/// Con más filtros de los que se guardan, no se da un número que no se sabe.
#[test]
fn why_last_dice_que_hubo_mas_filtros_de_los_que_se_cuentan() {
    let sys = FakeSystem {
        events: (0..100).map(|i| gone_drop(999_000 + i, i)).collect(),
        ..FakeSystem::admin()
    };
    let r = rewall(&sys, &["why", "--last"]);
    assert!(
        flat(&r.out).contains("Estos 100 descartes son de más de 64 filtros que ya no existen"),
        "{}",
        r.out
    );
}

/// `--watch` también los junta, si sabe que ya no existen: si la foto de WFP es anterior al
/// descarte, el filtro puede ser nuevo, y se explica aparte.
#[test]
fn why_watch_junta_los_filtros_que_ya_no_existen() {
    let sys = FakeSystem::admin();
    sys.watch
        .replace(vec![gone_drop(999_001, 1), gone_drop(999_002, 2)]);
    let r = rewall(&sys, &["why", "--watch"]);
    let text = flat(&r.out);
    assert_eq!(text.matches("no tiene internet").count(), 1, "{}", r.out);
    assert!(
        text.contains(
            "otra vez java.exe (2 descartes en total de 2 filtros que ya no existen, del"
        ),
        "{}",
        r.out
    );

    let sys = FakeSystem::admin();
    sys.watch
        .replace(vec![gone_drop(999_001, 1), gone_drop(999_002, 2)]);
    let r = rewall(&sys, &["why", "--watch", "--json"]);
    let last: serde_json::Value =
        serde_json::from_str(r.out.lines().last().expect("hay líneas")).expect("JSON");
    assert_eq!(last["count"], 2);
    assert_eq!(last["filter_id"], 999_002);
    assert_eq!(last["gone_filters"]["count"], 2);

    // Descartes de dentro de cien años: la foto es anterior a ellos.
    let later = 100 * 365 * 24 * 60 * 60;
    let sys = FakeSystem::admin();
    sys.watch.replace(vec![
        gone_drop(999_001, later),
        gone_drop(999_002, later + 1),
    ]);
    let r = rewall(&sys, &["why", "--watch"]);
    let text = flat(&r.out);
    assert_eq!(text.matches("no tiene internet").count(), 2, "{}", r.out);
    assert!(!text.contains("otra vez java.exe"), "{}", r.out);
}

// --- `rewall service` ---

#[test]
fn service_instala_y_quita() {
    let sys = FakeSystem {
        service_installed: true,
        ..FakeSystem::admin()
    };
    let r = rewall(&sys, &["service", "install"]);
    assert_eq!((r.code, r.err.as_str()), (exit::OK, ""));
    assert!(r.out.contains(r"C:\Program Files\ReWALL"), "{}", r.out);
    let r = rewall(&sys, &["service", "uninstall"]);
    assert_eq!((r.code, r.err.as_str()), (exit::OK, ""));
    assert!(r.out.contains("ya no está instalado"), "{}", r.out);
    assert_eq!(*sys.service.borrow(), ["instalar", "quitar"]);

    // Quitar lo que no está no es un error: es lo que se quería.
    let r = rewall(&FakeSystem::admin(), &["service", "uninstall"]);
    assert_eq!(r.code, exit::OK);
    assert!(r.out.contains("no hay nada que quitar"), "{}", r.out);
}

#[test]
fn service_sin_administrador_no_intenta_nada() {
    let sys = FakeSystem::default();
    for action in ["install", "uninstall"] {
        let r = rewall(&sys, &["service", action]);
        assert_eq!(r.code, exit::NEEDS_ADMIN);
        assert!(r.err.contains("consola de administrador"), "{}", r.err);
    }
    assert!(sys.service.borrow().is_empty());
}

#[test]
fn service_dice_por_que_ha_fallado() {
    let sys = FakeSystem::admin();
    for (action, starts) in [
        ("install", "rewall: no se ha instalado ReWALL: "),
        ("uninstall", "rewall: no se ha quitado ReWALL: "),
    ] {
        sys.service_fails.replace(Some(SetupError::OwnProgram {
            program: "rewall.exe".to_owned(),
        }));
        let r = rewall(&sys, &["service", action]);
        assert_eq!((r.code, r.out.as_str()), (exit::ERROR, ""));
        assert!(r.err.starts_with(starts), "{}", r.err);
        assert!(r.err.contains("de otra carpeta"), "{}", r.err);
    }
}

// ---------------------------------------------------------------------------------------------
// Auditoría de la fase 2 (prompt 34i): la consola.
// ---------------------------------------------------------------------------------------------

/// `F-89d34fceaa`: la carpeta de un programa la nombra cualquiera. Lo que se ofrece copiar no
/// puede llevar nada que la consola evalúe (`$(…)`, acento grave, `%`, comillas), y todo lo
/// demás que no sea claramente inocuo va entre comillas (I34).
#[test]
fn una_orden_para_copiar_no_lleva_lo_que_la_consola_evaluaria() {
    for hostile in [
        r"\device\harddiskvolume2\$(calc)\java.exe",
        "\\device\\harddiskvolume2\\a`calc\\java.exe",
        r"\device\harddiskvolume2\%temp%\java.exe",
        "\\device\\harddiskvolume2\\a\u{201D};calc\\java.exe",
    ] {
        let r = rewall(&FakeSystem::default(), &["why", hostile, "--state", STATE]);
        assert_eq!(r.code, exit::OK, "{}", r.err);
        let text = flat(&r.out);
        assert!(!text.contains("rewall why \\device"), "{}", r.out);
        assert!(!text.contains("rewall why \"\\device"), "{}", r.out);
        assert!(
            text.contains("No se ofrece la orden para copiar"),
            "{}",
            r.out
        );
    }

    let r = rewall(
        &FakeSystem::default(),
        &[
            "why",
            r"\device\harddiskvolume2\a&calc;x\java.exe",
            "--state",
            STATE,
        ],
    );
    assert!(
        flat(&r.out).contains(r#"rewall why "\device\harddiskvolume2\a&calc;x\java.exe""#),
        "{}",
        r.out
    );
}

/// `F-91dd023c64`: de una entrada del `PATH` (o de "App Paths") que no se puede comprobar no se
/// sabe si tiene el programa. No es lo mismo que no tenerlo: Windows puede ejecutar ese y no el
/// que se explica, y hay que decirlo (G2).
#[test]
fn una_entrada_que_no_se_puede_comprobar_se_avisa() {
    const UNKNOWN: &str = r"C:\Enlazada\java.exe";
    const JAVA_DIR: &str = r"C:\Program Files\Java\jdk-21\bin";
    let sys = |path_var: &str, app_paths: &[&str]| FakeSystem {
        path_var: Some(OsString::from(path_var)),
        app_paths: app_paths.iter().map(PathBuf::from).collect(),
        probe: CountingProbe {
            unknowable: vec![PathBuf::from(UNKNOWN)],
            ..CountingProbe::default()
        },
        ..FakeSystem::default()
    };
    let why = |sys: &FakeSystem| {
        let r = rewall(sys, &["why", "java", "--state", STATE]);
        assert_eq!(r.code, exit::OK, "{}", r.err);
        flat(&r.out)
    };
    let warned = |text: &str| text.contains("No se ha podido comprobar") && text.contains(UNKNOWN);

    let before = why(&sys(&format!(r"C:\Enlazada;{JAVA_DIR}"), &[]));
    assert!(warned(&before), "{before}");
    let registered = why(&sys(JAVA_DIR, &[UNKNOWN]));
    assert!(warned(&registered), "{registered}");
    // Detrás de la elegida, Windows no llega a mirarla.
    let after = why(&sys(&format!(r"{JAVA_DIR};C:\Enlazada"), &[]));
    assert!(!after.contains("No se ha podido comprobar"), "{after}");
    assert!(!after.contains(UNKNOWN), "{after}");

    // Una carpeta que no es Unicode no se puede convertir en otra con otro nombre.
    let mut dir: Vec<u16> = r"C:\x".encode_utf16().collect();
    dir.push(0xD800);
    dir.extend(format!(";{JAVA_DIR}").encode_utf16());
    let text = why(&FakeSystem {
        path_var: Some(OsString::from_wide(&dir)),
        ..FakeSystem::default()
    });
    assert!(text.contains("No se ha podido comprobar"), "{text}");
}

/// `X-8b19fbe52f`: un nombre de archivo que no es Unicode (un sustituto UTF-16 suelto) no se
/// convierte en otro: con `U+FFFD` en su sitio se abría y se explicaba el señuelo de al lado.
#[test]
fn una_ruta_que_no_es_unicode_no_se_cambia_por_otra() {
    let mut units: Vec<u16> = r"C:\Temp\a".encode_utf16().collect();
    units.push(0xD800);
    units.extend(".exe".encode_utf16());
    let hostile = OsString::from_wide(&units);
    let sys = FakeSystem {
        every_file_exists: true,
        served: Some(Served::default()),
        ..FakeSystem::admin()
    };
    for command in [
        &["why"][..],
        &["why", "--last"],
        &["why", "--watch"],
        &["log"],
    ] {
        let args = command.iter().map(OsString::from).chain([hostile.clone()]);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run(args, &mut out, &mut err, &sys);
        let out = String::from_utf8(out).expect("la salida es UTF-8");
        let err = String::from_utf8(err).expect("los errores son UTF-8");
        assert_eq!(code, exit::NOT_FOUND, "{command:?}: {out}{err}");
        assert!(out.is_empty(), "{command:?}: {out}");
        assert!(flat(&err).contains("Unicode"), "{command:?}: {err}");
    }
}

/// `F-bd244436f8`: un programa que prueba con muchos destinos o puertos no llena la consola con
/// una explicación entera por cada uno: pasado un tope, el resto va en una línea que dice cuántos.
#[test]
fn why_watch_no_explica_cada_destino_de_un_programa() {
    let drops = || {
        (1..=20)
            .map(|port| {
                let mut e = java_drop();
                e.remote_port = Some(port);
                e
            })
            .collect::<Vec<_>>()
    };
    // Y si reintenta cada destino, tampoco una línea de repetidos por cada uno.
    let sys = FakeSystem::admin();
    sys.watch
        .replace(drops().into_iter().flat_map(|e| [e.clone(), e]).collect());
    let r = rewall(&sys, &["why", "--watch"]);
    assert!(r.out.matches("otra vez").count() <= 3, "{}", r.out);

    let sys = FakeSystem::admin();
    sys.watch.replace(drops());
    let r = rewall(&sys, &["why", "--watch"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let explained = r.out.matches("no tiene internet").count();
    assert!((1..=3).contains(&explained), "{explained}\n{}", r.out);
    let text = flat(&r.out);
    assert!(text.contains("java.exe"), "{}", r.out);
    assert!(text.contains("sin explicar"), "{}", r.out);
    let all = format!("{} {}", text, flat(&r.err));
    let rest = 20 - explained;
    assert!(
        all.contains(&format!("{rest} bloqueos a otros destinos sin explicar")),
        "{all}"
    );

    // En JSON, igual: unas pocas líneas con diagnóstico y el resto, una corta cada una.
    let sys = FakeSystem::admin();
    sys.watch.replace(drops());
    let r = rewall(&sys, &["why", "--watch", "--json"]);
    let lines: Vec<serde_json::Value> = r
        .out
        .lines()
        .map(|l| serde_json::from_str(l).expect("JSON"))
        .collect();
    let diagnoses = lines
        .iter()
        .filter(|l| l.get("diagnosis").is_some())
        .count();
    assert!((1..=3).contains(&diagnoses), "{}", r.out);
    let unexplained = lines
        .iter()
        .filter(|l| l.get("unexplained").is_some())
        .count();
    assert_eq!(diagnoses + unexplained, 20, "{}", r.out);
}

/// `F-e550f28d6f`: un filtro que no está en la foto, con un descarte posterior a ella, puede ser
/// nuevo: se relee WFP antes de explicarlo, y no se dice que ya no existe.
#[test]
fn why_watch_no_da_por_desaparecido_un_filtro_nuevo() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("reloj")
        .as_secs();
    let mut new_filter = java_drop();
    new_filter.time = UtcTime::from_unix_seconds(i64::try_from(now + 60).expect("cabe"));
    let sys = FakeSystem::admin();
    // La foto con la que se empieza no lo tiene todavía.
    sys.first_snapshots
        .replace(vec![WfpSnapshot::new(SnapshotParts::default())]);
    sys.watch.replace(vec![new_filter]);
    let r = rewall(&sys, &["why", "--watch"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let text = flat(&r.out);
    assert!(text.contains("«amwall default-catch-all»"), "{}", r.out);
    assert!(!text.contains("El filtro 90255 ya no existe"), "{}", r.out);
    assert_eq!(text.matches("no tiene internet").count(), 1, "{}", r.out);
    assert!(
        flat(&r.err).contains("1 descartes que importan")
            || flat(&r.err).contains("1 descarte que importa"),
        "{}",
        r.err
    );
}

/// `X-76bb47abdd`: sin el servicio, `why --last` explica un descarte antiguo. Si el archivo de
/// esa ruta se ha cambiado después, su firma y su editor no son los de quien se bloqueó.
#[test]
fn why_last_no_atribuye_un_descarte_al_archivo_que_hay_ahora() {
    let sys = |changed: Option<i64>| FakeSystem {
        events: vec![java_drop()],
        probe: CountingProbe {
            changed: changed.map(UtcTime::from_unix_seconds),
            ..CountingProbe::default()
        },
        ..FakeSystem::admin()
    };
    let dropped = java_drop().time.unix_seconds();
    let before = rewall(&sys(Some(dropped - 60)), &["why", "--last"]);
    assert!(
        flat(&before.out).contains("Oracle America, Inc."),
        "{}",
        before.out
    );
    let after = rewall(&sys(Some(dropped + 60)), &["why", "--last"]);
    assert_eq!(after.code, exit::OK, "{}", after.err);
    let text = flat(&after.out);
    assert!(!text.contains("Oracle"), "{}", after.out);
    assert!(text.contains("cambi"), "{}", after.out);
}

/// Revisión del prompt 34i (`F-bd244436f8`, "ni por intervalo"): el mismo programa copiado en
/// muchas carpetas tampoco llena la consola de explicaciones.
#[test]
fn why_watch_tiene_un_tope_de_explicaciones_entre_todos_los_programas() {
    let sys = FakeSystem::admin();
    sys.watch.replace(
        (0..100)
            .map(|i| {
                let mut e = java_drop();
                e.app_id = Some(format!(r"\device\harddiskvolume2\copia{i}\java.exe"));
                e
            })
            .collect(),
    );
    let r = rewall(&sys, &["why", "--watch"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    let explained = r.out.matches("no tiene internet").count();
    assert!((1..=30).contains(&explained), "{explained}");
    let rest = 100 - explained;
    assert!(
        flat(&r.err).contains(&format!("{rest} bloqueos a otros destinos sin explicar")),
        "{}",
        r.err
    );
}

/// Revisión del prompt 34i: un programa con muchos descartes a la espera de releer WFP no ocupa
/// el sitio de los de otro.
#[test]
fn why_watch_un_programa_no_llena_la_espera_de_los_demas() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("reloj")
        .as_secs();
    let later = UtcTime::from_unix_seconds(i64::try_from(now + 60).expect("cabe"));
    let mut drops: Vec<NetEvent> = (1..=300)
        .map(|port| {
            let mut e = java_drop();
            e.time = later;
            e.remote_port = Some(port);
            e
        })
        .collect();
    let mut other = java_drop();
    other.time = later;
    other.app_id = Some(r"\device\harddiskvolume2\windows\system32\curl.exe".into());
    drops.push(other);
    let sys = FakeSystem::admin();
    sys.first_snapshots
        .replace(vec![WfpSnapshot::new(SnapshotParts::default())]);
    sys.watch.replace(drops);
    let r = rewall(&sys, &["why", "--watch"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert!(r.out.contains(r"C:\Windows\System32\curl.exe"), "{}", r.out);
}
