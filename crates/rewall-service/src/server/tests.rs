//! El servicio atendiendo el pipe, con un transporte, un reloj y un PC falsos. Lo que se espera sale de
//! `PLANS.md` ("Named pipe (fase 2)", R30 y D19) y del prompt 28.

use std::collections::VecDeque;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rewall_diag::{
    Diagnosis, DropGroup, DropGroups, EventClass, EventCollection, Program, Query, Verdict,
    explain_program,
};
use rewall_ipc::client::{handshake, read_notice, read_response, send_change, send_query};
use rewall_ipc::{
    BlockId, ChangeRequest, ExplainRequest, HistoryPage, Notice, PageLimit, ProgramPath,
    QueryRequest, Refusal, Response, Transport, UnverifiedChange, VerifiedClient,
};
use rewall_model::{
    ActionType, Condition, ConditionValue, Direction, Filter, FilterAction, Flags, Guid, Key,
    KnownFolder, LayerInfo, MatchType, NetEvent, NetEventKind, ProbeError, ProgramIdentity,
    Provider, RequestedWeight, ServiceState, SnapshotParts, SubLayer, SystemProbe, UninstallEntry,
    UtcTime, WfpReason, WfpSnapshot, wellknown as wk,
};

use super::{Client, Hub, Server, Sources};
use crate::alerts::tests::Disk;
use crate::alerts::{Alert, Alerts, Delivery};
use crate::desk::{Desk, SharedDesk};
use crate::history::{History, Owner};
use crate::protected::Protected;
use crate::watch::Listener as _;

const ME: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";
const SYSTEM: &str = "S-1-5-18";

const MINE: &str = r"\device\harddiskvolume2\users\yo\mio.exe";
const THEIRS: &str = r"\device\harddiskvolume2\users\otro\secreto.exe";
const THEIR_VPN: &str = r"\device\harddiskvolume2\users\otro\appdata\local\vpn uno\vpn uno.exe";
const INSTALLED_VPN: &str = r"\device\harddiskvolume2\program files\vpn uno\vpn uno.exe";
const INSTALLED: &str = r"\device\harddiskvolume2\program files\";

/// Lo que no puede llegarle nunca a quien no es administrador y no es «otro».
const FOREIGN: [&str; 3] = ["users\\\\otro", "Users\\\\otro", "secreto"];

fn epoch() -> UtcTime {
    UtcTime::from_unix_seconds(1_797_897_600)
}

// --- El PC falso ---

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn app(path: &str) -> Condition {
    Condition {
        field: Key::Guid(wk::FWPM_CONDITION_ALE_APP_ID),
        match_type: MatchType::Equal,
        value: ConditionValue::Blob(utf16(path)),
    }
}

const VPN: Key = Key::Guid(Guid::from_u128(0x7E51));
const VPN_SUBLAYER: Key = Key::Guid(Guid::from_u128(0x7E52));

fn filter(id: u64, name: &str, action: ActionType, weight: u64, apps: &[&str]) -> Filter {
    Filter {
        filter_id: id,
        key: Key::Guid(Guid::from_u128(u128::from(id))),
        name: name.to_owned(),
        description: String::new(),
        flags: Flags::default(),
        provider_key: Some(VPN),
        layer_key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        sublayer_key: VPN_SUBLAYER,
        weight: RequestedWeight::Auto,
        effective_weight: weight,
        action: FilterAction::new(action),
        conditions: apps.iter().map(|path| app(path)).collect(),
    }
}

/// Un bloqueo que nombra mi programa y los de otro usuario, y un permiso de más peso para otro.
fn snapshot() -> WfpSnapshot {
    let layer = |layer_id, key: Guid| LayerInfo {
        key: Key::Guid(key),
        layer_id,
        name: String::new(),
    };
    WfpSnapshot::new(SnapshotParts {
        providers: vec![Provider {
            key: VPN,
            name: "VPN Uno".to_owned(),
            description: String::new(),
            flags: Flags::default(),
            service_name: None,
        }],
        sublayers: vec![SubLayer {
            key: VPN_SUBLAYER,
            name: "VPN Uno".to_owned(),
            description: String::new(),
            flags: Flags::default(),
            provider_key: Some(VPN),
            weight: 0x9000,
        }],
        layers: vec![
            layer(48, wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            layer(50, wk::FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        ],
        filters: vec![
            filter(1, "kill switch", ActionType::Block, 1, &[MINE, THEIRS]),
            filter(2, "Allow secreto.exe", ActionType::Permit, 9, &[THEIRS]),
            filter(
                3,
                "sus programas",
                ActionType::Permit,
                8,
                &[THEIR_VPN, INSTALLED_VPN],
            ),
        ],
    })
}

/// Lo que pregunta el servicio al sistema, y lo que tarda cada pregunta en el reloj falso.
#[derive(Clone)]
struct Pc {
    asked: Arc<Mutex<Vec<String>>>,
    clock: Clock,
    takes: Arc<Mutex<Duration>>,
    unheld: Arc<AtomicBool>,
}

impl Pc {
    fn note(&self, what: &str) {
        self.asked.lock().unwrap().push(what.to_owned());
        let takes = *self.takes.lock().unwrap();
        self.clock.advance(takes);
    }
}

impl SystemProbe for Pc {
    fn file_stamp(
        &self,
        _: &std::path::Path,
    ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
        Ok(None)
    }
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        self.note(&path.to_string_lossy());
        Ok(true)
    }

    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        self.note(nt_path);
        let rest = nt_path.strip_prefix(r"\device\harddiskvolume2");
        Ok(rest.map(|rest| PathBuf::from(format!("C:{rest}"))))
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        self.note(name);
        Ok(ServiceState::Missing)
    }

    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        self.note("programas instalados");
        Ok(Vec::new())
    }

    fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        Ok(None)
    }

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        self.note(&path.to_string_lossy());
        Ok(None)
    }
}

impl Sources for Pc {
    fn ui_unheld(&self) -> bool {
        self.unheld.load(Ordering::Relaxed)
    }

    fn snapshot(&self) -> Result<WfpSnapshot, WfpReason> {
        Ok(snapshot())
    }

    fn events(&self) -> EventCollection {
        EventCollection::On {
            keywords: Vec::new(),
        }
    }

    fn probe(&self) -> &dyn SystemProbe {
        self
    }
}

#[derive(Clone)]
struct Clock(Arc<Mutex<Instant>>, Arc<Mutex<VecDeque<Duration>>>);

impl Clock {
    fn start() -> Self {
        Self(Arc::new(Mutex::new(Instant::now())), Arc::default())
    }

    fn now(&self) -> Instant {
        if let Some(jump) = self.1.lock().unwrap().pop_front() {
            self.advance(jump);
        }
        *self.0.lock().unwrap()
    }

    fn advance(&self, time: Duration) {
        *self.0.lock().unwrap() += time;
    }
}

// --- El transporte falso ---

/// Un extremo de una conexión.
struct End {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: mpsc::Sender<Vec<u8>>,
    left: VecDeque<u8>,
    /// Como el `Stopper` del pipe: corta cualquier espera.
    stop: Arc<AtomicBool>,
    /// El otro lado no lee: escribirle no termina hasta que se agota el plazo.
    stuck: Arc<AtomicBool>,
    patience: Duration,
}

impl Read for End {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let deadline = Instant::now() + self.patience;
        while self.left.is_empty() {
            if self.stop.load(Ordering::SeqCst) {
                return Err(ErrorKind::ConnectionAborted.into());
            }
            match self.rx.recv_timeout(Duration::from_millis(5)) {
                Ok(bytes) => self.left.extend(bytes),
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() >= deadline => {
                    return Err(ErrorKind::TimedOut.into());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        let n = buffer.len().min(self.left.len());
        for (to, from) in buffer.iter_mut().zip(self.left.drain(..n)) {
            *to = from;
        }
        Ok(n)
    }
}

impl Write for End {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let deadline = Instant::now() + Duration::from_millis(600);
        while self.stuck.load(Ordering::SeqCst) {
            if self.stop.load(Ordering::SeqCst) {
                return Err(ErrorKind::ConnectionAborted.into());
            }
            if Instant::now() >= deadline {
                return Err(ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(5));
        }
        self.tx
            .send(buffer.to_vec())
            .map_err(|_| ErrorKind::BrokenPipe)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// El cliente como lo ve el servicio.
struct Fake {
    end: End,
    user: String,
    admin: bool,
    ui: bool,
    /// El token de su conexión no confirma quién es.
    doubtful: bool,
}

struct Ui;
impl VerifiedClient for Ui {}

impl Client for Fake {
    type Io<'a> = &'a mut End;

    fn authenticate(&mut self) -> bool {
        !self.doubtful
    }

    fn user(&self) -> &str {
        &self.user
    }

    fn is_administrator(&self) -> bool {
        self.admin
    }

    fn is_ui(&self) -> bool {
        self.ui
    }

    fn within(&mut self, _: Duration) -> &mut End {
        &mut self.end
    }

    fn authorize(&self, change: UnverifiedChange) -> Option<ChangeRequest> {
        self.ui.then(|| change.authorize(&Ui))
    }

    fn is_open(&mut self) -> bool {
        match self.end.rx.try_recv() {
            Ok(bytes) => {
                self.end.left.extend(bytes);
                true
            }
            Err(mpsc::TryRecvError::Empty) => true,
            Err(mpsc::TryRecvError::Disconnected) => false,
        }
    }

    fn finish(self, _: Duration) {}
}

/// El lado del programa que pregunta.
struct App {
    end: End,
    /// Si el servicio puede escribirle.
    stuck: Arc<AtomicBool>,
    serving: JoinHandle<()>,
}

impl App {
    fn ask(&mut self, query: &QueryRequest) -> Response {
        send_query(&mut self.end, query).expect("se manda");
        read_response(&mut self.end).expect("contesta")
    }

    fn change(&mut self, change: &ChangeRequest) -> Response {
        send_change(&mut self.end, change).expect("se manda");
        read_response(&mut self.end).expect("contesta")
    }

    fn history(&mut self) -> HistoryPage {
        let query = QueryRequest::History {
            from: None,
            limit: PageLimit::MAX,
        };
        match self.ask(&query) {
            Response::History(page) => page,
            other => panic!("{other:?}"),
        }
    }

    fn subscribe(&mut self) {
        assert_eq!(self.ask(&QueryRequest::Subscribe), Response::Subscribed);
    }

    fn notice(&mut self) -> Notice {
        read_notice(&mut self.end).expect("llega un aviso")
    }

    fn hears_nothing(&mut self) {
        let patience = std::mem::replace(&mut self.end.patience, Duration::from_millis(300));
        let heard = read_notice(&mut self.end);
        self.end.patience = patience;
        assert!(heard.is_err(), "{heard:?}");
    }

    /// Lo que espera a que el servicio suelte la conexión.
    fn closed(self) {
        drop(self.end);
        finished(self.serving);
    }
}

fn finished(serving: JoinHandle<()>) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !serving.is_finished() {
        assert!(Instant::now() < deadline, "la conexión no se suelta");
        thread::sleep(Duration::from_millis(5));
    }
    serving.join().expect("sin pánicos");
}

// --- El servicio ---

struct World {
    server: Arc<Server<Pc>>,
    desk: Arc<Mutex<SharedDesk>>,
    hub: Arc<Hub>,
    clock: Clock,
    pc: Pc,
    stop: Arc<AtomicBool>,
}

impl World {
    fn new() -> Self {
        let clock = Clock::start();
        let pc = Pc {
            asked: Arc::default(),
            clock: clock.clone(),
            takes: Arc::default(),
            unheld: Arc::default(),
        };
        let disk = Disk::default();
        let history = History::open(Ok(Arc::new(disk.clone())), Box::new(epoch));
        let hub = Arc::new(Hub::default());
        let (to, now) = (Arc::clone(&hub), clock.clone());
        let desk = Desk::shared(
            history,
            Alerts::open(disk.storage()),
            Protected::default(),
            move || now.now(),
            move |delivery| to.post(delivery),
        );
        let desk = Arc::new(Mutex::new(desk));
        let now = clock.clone();
        let server = Server::new(
            Arc::clone(&desk),
            Arc::clone(&hub),
            pc.clone(),
            Protected::new([INSTALLED], []),
            move || now.now(),
        );
        Self {
            server: Arc::new(server),
            desk,
            hub,
            clock,
            pc,
            stop: Arc::default(),
        }
    }

    fn connect_as(&self, user: &str, admin: bool, ui: bool) -> App {
        self.open(user, admin, ui, false)
    }

    fn open(&self, user: &str, admin: bool, ui: bool, doubtful: bool) -> App {
        let (to_server, from_app) = mpsc::channel();
        let (to_app, from_server) = mpsc::channel();
        let stuck = Arc::new(AtomicBool::new(false));
        let end = |rx, tx, stuck, stop| End {
            rx,
            tx,
            left: VecDeque::new(),
            stop,
            stuck,
            patience: Duration::from_secs(5),
        };
        let fake = Fake {
            end: end(from_app, to_app, Arc::clone(&stuck), Arc::clone(&self.stop)),
            user: user.to_owned(),
            admin,
            ui,
            doubtful,
        };
        let server = Arc::clone(&self.server);
        let serving = thread::spawn(move || server.serve(fake));
        let mut app = App {
            end: end(from_server, to_server, Arc::default(), Arc::default()),
            stuck,
            serving,
        };
        handshake(&mut app.end).expect("saludo");
        app
    }

    fn connect(&self, user: &str) -> App {
        self.connect_as(user, false, false)
    }

    /// Lo que hace el hilo que vigila: un bloqueo explicado.
    fn record(&self, user: &str, path: &str, diagnosis: Diagnosis) -> BlockId {
        let group = group(user, path);
        let mut desk = self.desk.lock().unwrap();
        desk.explained(&group, diagnosis).expect("se guarda")
    }

    fn block(&self, user: &str, path: &str) -> BlockId {
        self.record(user, path, plain(path))
    }

    /// Pasa el rato de juntar avisos y salen los que tocan.
    fn tick(&self) {
        self.clock.advance(Duration::from_secs(10));
        self.desk.lock().unwrap().tick();
    }
}

fn group(user: &str, path: &str) -> DropGroup {
    let event = NetEvent {
        time: epoch(),
        kind: NetEventKind::ClassifyDrop {
            filter_id: 1,
            layer_id: 48,
            direction: Direction::Outbound,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        },
        ip_protocol: Some(6),
        local_addr: None,
        remote_addr: Some([192, 0, 2, 1].into()),
        local_port: None,
        remote_port: Some(443),
        app_id: Some(path.to_owned()),
        user_sid: Some(user.to_owned()),
        package_sid: None,
    };
    let mut groups = DropGroups::new();
    groups.add_classified(event, EventClass::Relevant, false);
    groups.groups()[0].clone()
}

fn plain(path: &str) -> Diagnosis {
    Diagnosis {
        program: Program {
            nt_path: Some(path.to_owned()),
            ..Program::default()
        },
        verdict: Verdict::Blocked,
        connection: None,
        query: None,
        filter_id: Some(1),
        layer: None,
        filter: None,
        sublayer: None,
        provider: None,
        strength: None,
        arbitration: None,
        owner: None,
        others: None,
        simulation: Vec::new(),
        case: None,
        actions: Vec::new(),
        notes: Vec::new(),
    }
}

/// El de verdad, del motor, con todo lo ajeno que puede llevar.
fn full(path: &str) -> Diagnosis {
    let clock = Clock::start();
    let pc = Pc {
        asked: Arc::default(),
        clock,
        takes: Arc::default(),
        unheld: Arc::default(),
    };
    explain_program(&snapshot(), &Query::outbound_tcp(path), &pc)
}

fn json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).expect("JSON")
}

/// Ni el texto ni los bytes de una condición llevan nada ajeno.
fn assert_nothing_foreign(diagnosis: &Diagnosis) {
    let text = json(diagnosis);
    for sign in FOREIGN {
        assert!(!text.contains(sign), "{sign}: {text}");
    }
    let blobs = diagnosis.filter.iter().flat_map(|f| &f.conditions);
    for path in blobs.filter_map(|c| c.value.blob_as_utf16()) {
        assert_eq!(path, MINE, "solo mi programa");
    }
}

fn explain(path: &str) -> QueryRequest {
    QueryRequest::Explain(ExplainRequest {
        program: ProgramPath::new(path).expect("ruta"),
        transport: Transport::Tcp,
        to: None,
    })
}

fn explanation(response: Response) -> Diagnosis {
    match response {
        Response::Explanation(diagnosis) => *diagnosis,
        other => panic!("{other:?}"),
    }
}

fn id_of(notice: &Notice) -> BlockId {
    match notice {
        Notice::Block(entry) | Notice::Update(entry) => entry.id,
        other => panic!("{other:?}"),
    }
}

// --- Los tests ---

#[test]
fn cada_consulta_tiene_su_respuesta_por_la_misma_conexion() {
    let world = World::new();
    let id = world.block(ME, MINE);
    let mut app = world.connect(ME);

    let Response::Status(status) = app.ask(&QueryRequest::Status) else {
        panic!("status");
    };
    assert_eq!(status.history, Some(world.desk.lock().unwrap().status()));
    assert_eq!(
        status.events,
        Some(EventCollection::On {
            keywords: Vec::new()
        })
    );
    assert_eq!(status.providers.len(), 1);

    let page = app.history();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].id, id);

    let diagnosis = explanation(app.ask(&explain(MINE)));
    assert_eq!(diagnosis.verdict, Verdict::Blocked);
    assert_eq!(diagnosis.program.nt_path.as_deref(), Some(MINE));

    app.subscribe();
    app.closed();
}

#[test]
fn el_servicio_no_abre_ni_busca_la_ruta_que_manda_el_cliente() {
    let world = World::new();
    let mut app = world.connect(ME);
    let diagnosis = explanation(app.ask(&explain(MINE)));
    assert_eq!(diagnosis.program.identity, None);
    assert_eq!(diagnosis.program.path, None);
    // Ni la ruta NT ni la normal en la que se habría convertido.
    let asked = world.pc.asked.lock().unwrap().join("\n");
    assert!(!asked.contains("mio.exe"), "{asked}");
}

#[test]
fn un_cambio_de_quien_no_es_la_interfaz_se_rechaza_y_no_hace_nada() {
    let world = World::new();
    world.block(ME, MINE);
    let program = ProgramPath::new(MINE).unwrap();
    let mute = ChangeRequest::Mute { program };

    for admin in [false, true] {
        let mut other = world.connect_as(ME, admin, false);
        assert_eq!(other.change(&mute), Response::Refused(Refusal::NotAllowed));
        assert!(!other.history().entries[0].muted);
        other.closed();
    }

    let mut ui = world.connect_as(ME, false, true);
    assert_eq!(ui.change(&mute), Response::Done);
    assert!(ui.history().entries[0].muted);
    // Solo para quien lo pide.
    let mut admin = world.connect_as(OTHER, true, false);
    assert!(!admin.history().entries[0].muted);
}

#[test]
fn dos_usuarios_a_la_vez_reciben_cada_uno_lo_suyo_y_lo_del_sistema() {
    let world = World::new();
    let mut mine = world.connect(ME);
    let mut theirs = world.connect(OTHER);
    mine.subscribe();
    theirs.subscribe();

    let a = world.block(ME, MINE);
    world.tick();
    assert_eq!(id_of(&mine.notice()), a);
    theirs.hears_nothing();

    let b = world.block(OTHER, THEIRS);
    world.tick();
    assert_eq!(id_of(&theirs.notice()), b);
    mine.hears_nothing();

    let c = world.block(SYSTEM, r"\device\harddiskvolume2\windows\system32\svc.exe");
    world.tick();
    assert_eq!(id_of(&mine.notice()), c);
    assert_eq!(id_of(&theirs.notice()), c);

    let ids =
        |mut app: App| -> Vec<BlockId> { app.history().entries.iter().map(|e| e.id).collect() };
    assert_eq!(ids(world.connect(ME)), [c, a]);
    assert_eq!(ids(world.connect(OTHER)), [c, b]);
    assert_eq!(ids(world.connect_as(ME, true, false)), [c, b, a]);
}

#[test]
fn a_quien_no_es_administrador_no_le_llega_nada_de_programas_ajenos() {
    let world = World::new();
    let diagnosis = full(MINE);
    // El caso es real: sin filtrar, el diagnóstico los nombra.
    let raw = json(&diagnosis);
    assert!(raw.contains("secreto.exe"), "{raw}");
    assert!(raw.contains("users\\\\otro\\\\appdata"), "{raw}");
    assert!(
        diagnosis
            .filter
            .as_ref()
            .is_some_and(|f| f.conditions.len() == 2)
    );

    let mut app = world.connect(ME);
    app.subscribe();
    let mut ask = world.connect(ME);
    world.record(ME, MINE, diagnosis.clone());
    world.record(SYSTEM, MINE, diagnosis.clone());
    world.tick();

    for _ in 0..2 {
        let Notice::Block(entry) = app.notice() else {
            panic!("aviso");
        };
        assert_nothing_foreign(&entry.diagnosis);
    }
    for entry in ask.history().entries {
        assert_nothing_foreign(&entry.diagnosis);
    }
    assert_nothing_foreign(&explanation(ask.ask(&explain(MINE))));

    let Response::Status(status) = ask.ask(&QueryRequest::Status) else {
        panic!("status");
    };
    let text = json(&status);
    for sign in FOREIGN {
        assert!(!text.contains(sign), "{sign}: {text}");
    }
    // Lo instalado para todos sigue ahí.
    assert!(text.contains("program files\\\\vpn uno"), "{text}");

    let mut admin = world.connect_as(ME, true, false);
    let all = json(&admin.history());
    assert!(all.contains("secreto.exe"), "{all}");
    let Response::Status(status) = admin.ask(&QueryRequest::Status) else {
        panic!("status");
    };
    assert!(json(&status).contains("users\\\\otro"));
}

#[test]
fn un_cliente_que_no_lee_sus_avisos_no_frena_a_los_demas_y_se_le_suelta() {
    let world = World::new();
    let mut deaf = world.connect(ME);
    deaf.subscribe();
    let mut other = world.connect(OTHER);
    other.subscribe();
    deaf.stuck.store(true, Ordering::SeqCst);

    let started = Instant::now();
    for n in 0..200 {
        world.block(ME, &format!(r"\device\harddiskvolume2\mio-{n}.exe"));
        world.tick();
    }
    let b = world.block(OTHER, THEIRS);
    world.tick();
    assert_eq!(id_of(&other.notice()), b);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "quien vigila y los demás no esperan"
    );
    assert!(world.hub.queued_bytes() <= Hub::MAX_BYTES);
    // Al agotarse el plazo de la escritura, el servicio cierra esa conexión.
    finished(deaf.serving);
}

#[test]
fn sin_nadie_conectado_el_aviso_queda_pendiente_y_llega_al_conectar() {
    let world = World::new();
    let a = world.block(ME, MINE);
    let s = world.block(SYSTEM, r"\device\harddiskvolume2\windows\system32\svc.exe");
    world.tick();

    // Quien no es la interfaz recibe una copia, pero no se los quita.
    let mut script = world.connect(ME);
    script.subscribe();
    let mut got = [id_of(&script.notice()), id_of(&script.notice())];
    got.sort();
    assert_eq!(got, [a, s]);

    let mut tray = world.connect_as(ME, false, true);
    tray.subscribe();
    let mut got = [id_of(&tray.notice()), id_of(&tray.notice())];
    got.sort();
    assert_eq!(got, [a, s]);
    tray.closed();

    let mut again = world.connect_as(ME, false, true);
    again.subscribe();
    again.hears_nothing();
    // El del sistema, también para el otro, y solo él.
    let mut theirs = world.connect_as(OTHER, false, true);
    theirs.subscribe();
    assert_eq!(id_of(&theirs.notice()), s);
    theirs.hears_nothing();
}

#[test]
fn lo_pendiente_tiene_tope_y_nadie_echa_lo_de_otro() {
    let world = World::new();
    let theirs = world.block(OTHER, THEIRS);
    world.tick();
    for n in 0..2000 {
        let path = format!(r"\device\harddiskvolume2\{}-{n}.exe", "x".repeat(2000));
        world.block(ME, &path);
        world.tick();
    }
    assert!(world.hub.queued_bytes() <= Hub::MAX_BYTES);
    let mut tray = world.connect_as(OTHER, false, true);
    tray.subscribe();
    assert_eq!(id_of(&tray.notice()), theirs);
}

#[test]
fn lo_de_programa_desconocido_solo_le_llega_al_administrador() {
    let world = World::new();
    let mut user = world.connect(ME);
    user.subscribe();
    let mut admin = world.connect_as(ME, true, false);
    admin.subscribe();
    let id = world.block("", MINE);
    world.tick();
    assert_eq!(id_of(&admin.notice()), id);
    user.hears_nothing();
}

#[test]
fn quien_silencia_un_programa_del_sistema_no_recibe_su_aviso() {
    let world = World::new();
    let program = r"\device\harddiskvolume2\windows\system32\svc.exe";
    let mut ui = world.connect_as(ME, false, true);
    let mute = ChangeRequest::Mute {
        program: ProgramPath::new(program).unwrap(),
    };
    assert_eq!(ui.change(&mute), Response::Done);
    ui.subscribe();
    let mut other = world.connect(OTHER);
    other.subscribe();
    let id = world.block(SYSTEM, program);
    world.tick();
    assert_eq!(id_of(&other.notice()), id);
    ui.hears_nothing();
}

#[test]
fn si_un_bloqueo_sigue_la_cuenta_se_pone_al_dia_sin_otro_aviso() {
    let world = World::new();
    let mut app = world.connect(ME);
    app.subscribe();
    let id = world.block(ME, MINE);
    world.tick();
    assert!(matches!(app.notice(), Notice::Block(entry) if entry.id == id));
    assert!(world.desk.lock().unwrap().repeated(id, epoch()));
    world.clock.advance(Duration::from_secs(60));
    world.tick();
    match app.notice() {
        Notice::Update(entry) => assert_eq!((entry.id, entry.count), (id, 2)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn muchos_a_la_vez_van_en_un_solo_aviso() {
    let world = World::new();
    let mut app = world.connect(ME);
    app.subscribe();
    for n in 0..40 {
        // Rutas larguísimas: el aviso tiene que caber igual.
        let path = format!(r"\device\harddiskvolume2\{}{n}.exe", "ñ".repeat(8_000));
        world.block(ME, &path);
    }
    world.tick();
    match app.notice() {
        Notice::Many { blocks, more } => {
            let named = u64::try_from(blocks.len()).unwrap();
            assert!(named > 0, "nombra alguno");
            assert_eq!(named + more, 40);
        }
        other => panic!("{other:?}"),
    }
    app.hears_nothing();
}

#[test]
fn la_parada_suelta_enseguida_a_los_clientes_conectados() {
    let world = World::new();
    let idle = world.connect(ME);
    let mut subscribed = world.connect(ME);
    subscribed.subscribe();
    let mut deaf = world.connect(OTHER);
    deaf.subscribe();
    deaf.stuck.store(true, Ordering::SeqCst);
    world.block(OTHER, THEIRS);
    world.tick();

    let started = Instant::now();
    // Como al parar el servicio: el pipe corta las esperas y el servidor despierta a los suscritos.
    world.stop.store(true, Ordering::SeqCst);
    world.server.stop();
    for app in [idle, subscribed, deaf] {
        finished(app.serving);
    }
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn un_mensaje_que_no_se_entiende_solo_cierra_su_conexion() {
    let world = World::new();
    let mut good = world.connect(ME);
    let mut bad = world.connect(ME);
    bad.end
        .write_all(&[4, 0, 0, 0, b'n', b'o', b'!', b'!'])
        .unwrap();
    finished(bad.serving);
    assert!(good.history().entries.is_empty());
}

#[test]
fn quien_pregunta_sin_parar_espera_y_los_demas_no() {
    let world = World::new();
    let mut greedy = world.connect(ME);
    let busy = Response::Refused(Refusal::Busy);
    let answered = (0..100)
        .take_while(|_| greedy.ask(&explain(MINE)) != busy)
        .count();
    assert!((1..100).contains(&answered), "{answered}");
    // Con otra conexión tampoco: el tope es del usuario.
    assert_eq!(world.connect(ME).ask(&QueryRequest::Status), busy);
    assert_ne!(world.connect(OTHER).ask(&QueryRequest::Status), busy);
    // Pasado un rato vuelve a contestar.
    world.clock.advance(Duration::from_secs(60));
    assert_ne!(greedy.ask(&explain(MINE)), busy);
}

#[test]
fn explicar_un_programa_tiene_un_tiempo_limite() {
    let world = World::new();
    *world.pc.takes.lock().unwrap() = Duration::from_secs(3);
    let mut app = world.connect(ME);
    let diagnosis = explanation(app.ask(&explain(MINE)));
    assert_eq!(diagnosis.verdict, Verdict::Blocked);
    let asked = world.pc.asked.lock().unwrap().len();
    assert!(asked <= 2, "pasado el plazo no se pregunta más: {asked}");
}

#[test]
fn el_estado_del_cache_no_salta_de_usuario() {
    let world = World::new();
    let mut admin = world.connect_as(ME, true, false);
    let mut user = world.connect(OTHER);
    let Response::Status(first) = admin.ask(&QueryRequest::Status) else {
        panic!("status");
    };
    let Response::Status(second) = user.ask(&QueryRequest::Status) else {
        panic!("status");
    };
    assert!(json(&first).contains("users\\\\otro"));
    assert!(!json(&second).contains("users\\\\otro"));
}

#[test]
fn lo_del_sistema_que_la_interfaz_no_llego_a_recibir_vuelve_a_quedar_pendiente() {
    let hub = Hub::default();
    hub.post(Delivery {
        to: Owner::System,
        alert: Alert::Many {
            blocks: Vec::new(),
            more: 3,
        },
    });
    let first = hub.subscribe(ME, false, true);
    hub.unsubscribe(first);
    let again = hub.subscribe(ME, false, true);
    assert!(hub.next(again, Duration::ZERO).is_some());
}

/// Lo que dice su número de proceso no basta: sin el token de la conexión, ni se le contesta.
#[test]
fn a_quien_no_se_confirma_quien_es_no_se_le_contesta() {
    let world = World::new();
    world.block(MINE, r"\device\harddiskvolume2\juego\mio.exe");
    let mut app = world.open(MINE, true, false, true);
    let query = QueryRequest::History {
        from: None,
        limit: PageLimit::MAX,
    };
    // Puede que ni llegue a salir: el servicio ya ha soltado la conexión.
    let _ = send_query(&mut app.end, &query);
    assert!(read_response(&mut app.end).is_err(), "no contesta");
    app.closed();
}

/// F-b9149bca4d: que la interfaz de otro usuario recoja un aviso del sistema no lo da por entregado a los demás.
#[test]
fn un_aviso_del_sistema_que_recoge_otro_sigue_pendiente_para_mi() {
    let world = World::new();
    let mut theirs = world.connect_as(OTHER, false, true);
    theirs.subscribe();
    let id = world.block(SYSTEM, r"\device\harddiskvolume2\windows\system32\svc.exe");
    world.tick();
    assert_eq!(id_of(&theirs.notice()), id);

    let mut mine = world.connect_as(ME, false, true);
    mine.subscribe();
    assert_eq!(id_of(&mine.notice()), id);
    // Y a quien ya lo recibió no le llega otra vez.
    theirs.closed();
    let mut again = world.connect_as(OTHER, false, true);
    again.subscribe();
    again.hears_nothing();
}

/// F-b9149bca4d: lo que mi interfaz no llegó a leer vuelve a quedar pendiente, aunque la de otro lo recibiera.
/// Y lo de programa desconocido, igual entre administradores.
#[test]
fn lo_de_varios_que_no_llegue_a_leer_vuelve_aunque_otro_lo_recibiera() {
    for to in [Owner::System, Owner::Unknown] {
        let hub = Hub::default();
        let theirs = hub.subscribe(OTHER, true, true);
        let mine = hub.subscribe(ME, true, true);
        hub.post(Delivery {
            to: to.clone(),
            alert: Alert::Many {
                blocks: Vec::new(),
                more: 3,
            },
        });
        hub.unsubscribe(mine);
        let again = hub.subscribe(ME, true, true);
        assert!(hub.next(again, Duration::ZERO).is_some(), "{to:?}");
        assert!(hub.next(theirs, Duration::ZERO).is_some(), "{to:?}");
    }
}

/// F-076b4a793b: un estado que se quedó sin plazo (aquí, porque esperó su turno) no se guarda para otros.
#[test]
fn un_estado_a_medias_no_se_sirve_a_otros() {
    let complete = |world: &World| {
        let mut app = world.connect_as(ME, true, false);
        let Response::Status(report) = app.ask(&QueryRequest::Status) else {
            panic!("status");
        };
        json(&report)
    };
    let whole = complete(&World::new());

    let world = World::new();
    // Casi todo el plazo se va antes de empezar, y cada consulta tarda un poco.
    let jumps = [0, 0, 4900].map(Duration::from_millis);
    world.clock.1.lock().unwrap().extend(jumps);
    *world.pc.takes.lock().unwrap() = Duration::from_millis(200);
    assert_ne!(complete(&world), whole, "se quedó a medias");
    *world.pc.takes.lock().unwrap() = Duration::ZERO;
    assert_eq!(complete(&world), whole);
}

/// F-76ce55b268: `status` dice, a cualquiera, que el servicio no tiene cogida la interfaz, y deja de decirlo
/// en cuanto la coge, aunque el resto del informe salga de la caché.
#[test]
fn status_dice_si_la_interfaz_no_esta_cogida() {
    let world = World::new();
    let mut app = world.connect(ME);
    let mut unheld = || {
        let Response::Status(status) = app.ask(&QueryRequest::Status) else {
            panic!("status");
        };
        status.ui_unheld
    };
    world.pc.unheld.store(true, Ordering::Relaxed);
    assert!(unheld());
    world.pc.unheld.store(false, Ordering::Relaxed);
    assert!(!unheld());
}
