//! El bucle del servicio con un PC falso: su reloj solo avanza cuando el servicio espera o cuando algo
//! tarda. Lo que se espera sale de `PLANS.md` ("Servicio (fase 2)", R08, R13, R15 y R35).

use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rewall_diag::{Case, IdentityStatus};
use rewall_ipc::{BlockId, PageLimit};
use rewall_model::{
    ActionType, Direction, FileStamp, Filter, FilterAction, Flags, FolderProblem, Guid, Key,
    KnownFolder, LayerInfo, NetEvent, NetEventKind, ProbeError, ProgramIdentity, Provider,
    RequestedWeight, ServiceState, Signature, SignatureSource, SnapshotParts, SubLayer,
    UninstallEntry, UtcTime, WfpSnapshot, wellknown as wk,
};

use super::*;
use crate::alerts::{Alert, Alerts};
use crate::desk::Desk;
use crate::history::{History, Viewer};
use crate::protected::Protected;

const CONNECT_V4: u16 = 48;
const INBOUND_DISCARD: u16 = 13;
const VPN: Key = Key::Guid(Guid::from_u128(1));
const VPN_SUBLAYER: Key = Key::Guid(Guid::from_u128(2));
/// El filtro que está siempre.
const OLD_FILTER: u64 = 100;
const HOUR: Duration = Duration::from_secs(3600);

const fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

const fn micros(micros: u64) -> Duration {
    Duration::from_micros(micros)
}

const fn millis(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

/// Un filtro de la VPN, que existe entre dos momentos.
#[derive(Clone, Copy)]
struct Life {
    id: u64,
    name: &'static str,
    from: Duration,
    to: Duration,
}

/// Desde `at` hay otro archivo en la ruta de `app`, con esa hora de cambio.
#[derive(Clone, Copy)]
struct Swap {
    app: &'static str,
    at: Duration,
    changed: UtcTime,
}

fn swap(app: &'static str, at: Duration, changed: UtcTime) -> Swap {
    Swap { app, at, changed }
}

/// La hora del reloj en un momento contado desde que se encendió el PC.
fn clock_at(at: Duration) -> UtcTime {
    let start = UtcTime::from_unix_seconds(1_797_613_014).0;
    UtcTime(start + u64::try_from(at.as_nanos() / 100).expect("cabe"))
}

/// Un descarte del programa, a la hora de ese momento.
fn event_at(at: Duration, filter_id: u64, app: &str, port: u16) -> NetEvent {
    NetEvent {
        time: clock_at(at),
        ..event(filter_id, app, port)
    }
}

/// Los momentos se cuentan desde que se encendió el PC.
struct Pc {
    start: Instant,
    clock: Rc<Cell<Duration>>,
    stop_at: Duration,
    filters: Vec<Life>,
    /// Cuándo llega cada descarte.
    drops: Rc<RefCell<VecDeque<(Duration, NetEvent)>>>,
    /// Mientras BFE no funciona. Lo que se abrió antes ya no vale después.
    down: Vec<(Duration, Duration)>,
    collecting: Rc<Cell<bool>>,
    /// Cuándo la apaga otro.
    turned_off_at: Cell<Option<Duration>>,
    note_fails: bool,
    /// Los que pierde cada suscripción.
    lost: u64,
    read_takes: Duration,
    explain_takes: Duration,
    /// Lo que se tarda en escribir los bloqueos, cada cinco.
    save_takes: Duration,
    protected: Protected,
    /// Los archivos que se ponen en la ruta de un programa.
    swaps: Vec<Swap>,
    /// El programa cuyo archivo tarda en leerse, y cuánto.
    slow: Option<&'static str>,
    identify_takes: Duration,
    /// Lo que se tarda en mirar con qué archivo está una ruta.
    stamp_takes: Duration,
    /// Los ratos en los que en la ruta de un programa no hay archivo.
    missing: Vec<(&'static str, Duration, Duration)>,
    /// El programa cuya ruta no se traduce al leerlo aparte.
    untranslated_aside: Option<&'static str>,
    /// Si se está leyendo aparte: entonces no para al que vigila.
    aside: Cell<bool>,
    calls: Rc<RefCell<Vec<(Duration, &'static str)>>>,
    subscriptions: Rc<Cell<usize>>,
}

impl Pc {
    fn new(stop_at: Duration) -> Self {
        Self {
            start: Instant::now(),
            clock: Rc::default(),
            stop_at,
            filters: vec![Life {
                id: OLD_FILTER,
                name: "de siempre",
                from: Duration::ZERO,
                to: Duration::MAX,
            }],
            drops: Rc::default(),
            down: Vec::new(),
            collecting: Rc::new(Cell::new(true)),
            turned_off_at: Cell::new(None),
            note_fails: false,
            lost: 0,
            read_takes: millis(20),
            explain_takes: millis(1),
            save_takes: Duration::ZERO,
            protected: Protected::default(),
            swaps: Vec::new(),
            slow: None,
            identify_takes: Duration::ZERO,
            stamp_takes: Duration::ZERO,
            missing: Vec::new(),
            untranslated_aside: None,
            aside: Cell::new(false),
            calls: Rc::default(),
            subscriptions: Rc::default(),
        }
    }

    fn with_filter(mut self, id: u64, name: &'static str, from: Duration, to: Duration) -> Self {
        self.filters.push(Life { id, name, from, to });
        self
    }

    /// En orden de llegada.
    fn with_drops(self, drops: impl IntoIterator<Item = (Duration, NetEvent)>) -> Self {
        self.drops.borrow_mut().extend(drops);
        self
    }

    /// Cuál de los archivos de esa ruta está ahora (0, el primero) y cuándo cambió.
    fn file(&self, path: &Path) -> (u64, UtcTime) {
        let now = self.clock.get();
        let mut file = (0, UtcTime(1));
        for swap in &self.swaps {
            if swap.at <= now && path == Path::new(swap.app) {
                file = (file.0 + 1, swap.changed);
            }
        }
        file
    }

    fn call(&self, what: &'static str) {
        self.calls.borrow_mut().push((self.clock.get(), what));
    }

    fn times(&self, what: &str) -> Vec<Duration> {
        let calls = self.calls.borrow();
        let same = calls.iter().filter(|(_, call)| *call == what);
        same.map(|(at, _)| *at).collect()
    }

    fn advance(&self, time: Duration) {
        self.clock.set(self.clock.get() + time);
    }

    fn is_down(&self, now: Duration) -> bool {
        self.down
            .iter()
            .any(|(from, to)| (*from..*to).contains(&now))
    }

    fn run(&self) -> Seen<'_> {
        self.run_with(true, [])
    }

    fn run_with(&self, saves: bool, forgotten: impl IntoIterator<Item = u64>) -> Seen<'_> {
        let mut seen = Seen {
            pc: self,
            blocks: Vec::new(),
            health: Vec::new(),
            saves,
            forgotten: forgotten.into_iter().collect(),
            repeats: Vec::new(),
            ticks: Vec::new(),
            written: 0,
        };
        self.listen(&mut seen);
        seen
    }

    fn listen(&self, listener: &mut dyn Listener) {
        watch(self, listener);
        assert_eq!(self.subscriptions.get(), 0, "la suscripción se cancela");
    }
}

impl System for Pc {
    fn connect(&self) -> Result<Box<dyn Wfp + '_>, WfpReason> {
        self.call("conectar");
        let session = PcSession {
            pc: self,
            since: self.clock.get(),
        };
        session.answer(())?;
        Ok(Box::new(session))
    }

    fn probe(&self) -> &dyn SystemProbe {
        self
    }

    fn identifier(&self) -> Box<dyn Identifier + '_> {
        Box::new(PcIdentifier {
            pc: self,
            asked: None,
        })
    }

    fn protected(&self) -> Protected {
        self.protected.clone()
    }

    fn note_collection_was_off(&self) -> Result<(), ServiceError> {
        self.call("anotar");
        if self.note_fails {
            return Err(ServiceError::Timeout);
        }
        Ok(())
    }

    fn now(&self) -> Instant {
        self.start + self.clock.get()
    }

    fn utc_now(&self) -> UtcTime {
        clock_at(self.clock.get())
    }

    fn wait_stop(&self, limit: Duration) -> bool {
        let until = self.clock.get().saturating_add(limit);
        let stop = until >= self.stop_at;
        self.clock
            .set(until.min(self.stop_at).max(self.clock.get()));
        stop
    }
}

/// Lee aparte: el que vigila sigue mientras, y la respuesta está cuando pasa lo que se tarda.
struct PcIdentifier<'a> {
    pc: &'a Pc,
    /// Cuándo estará.
    asked: Option<(Duration, Request)>,
}

impl Identifier for PcIdentifier<'_> {
    fn start(&mut self, request: Request) {
        assert!(self.asked.is_none(), "una cada vez");
        let slow = self.pc.slow.is_some_and(|slow| request.nt_path == slow);
        let takes = if slow {
            self.pc.identify_takes
        } else {
            Duration::ZERO
        };
        self.asked = Some((self.pc.clock.get() + takes, request));
    }

    fn finished(&mut self, limit: Duration) -> Option<Identified> {
        let now = self.pc.clock.get();
        let (at, request) = self.asked.take_if(|(at, _)| *at <= now + limit)?;
        self.pc.clock.set(at.max(now));
        self.pc.aside.set(true);
        let done = identify(self.pc, &request);
        self.pc.aside.set(false);
        Some(done)
    }
}

struct PcSession<'a> {
    pc: &'a Pc,
    since: Duration,
}

impl PcSession<'_> {
    fn answer<T>(&self, value: T) -> Result<T, WfpReason> {
        let now = self.pc.clock.get();
        let cut = |(from, _): &(Duration, Duration)| self.since < *from && *from <= now;
        if self.pc.is_down(now) || self.pc.down.iter().any(cut) {
            return Err(gone_away());
        }
        Ok(value)
    }

    fn alive(&self) -> impl Iterator<Item = Filter> {
        let now = self.pc.clock.get();
        let alive = move |life: &&Life| (life.from..life.to).contains(&now);
        self.pc.filters.iter().filter(alive).map(filter)
    }
}

fn gone_away() -> WfpReason {
    WfpReason::Api {
        call: "FwpmEngineOpen0".to_owned(),
        code: 1722,
        message: String::new(),
    }
}

impl Wfp for PcSession<'_> {
    fn is_collecting(&self) -> Result<Option<bool>, WfpReason> {
        let off = self.pc.turned_off_at.get();
        if off.is_some_and(|at| at <= self.pc.clock.get()) {
            self.pc.turned_off_at.set(None);
            self.pc.collecting.set(false);
        }
        self.answer(Some(self.pc.collecting.get()))
    }

    fn start_collecting(&self) -> Result<(), WfpReason> {
        self.pc.call("encender");
        self.pc.collecting.set(true);
        self.answer(())
    }

    fn subscribe(&self) -> Result<Box<dyn EventSource>, WfpReason> {
        self.pc.call("suscribirse");
        self.pc.subscriptions.set(self.pc.subscriptions.get() + 1);
        self.answer(Box::new(PcEvents {
            clock: Rc::clone(&self.pc.clock),
            drops: Rc::clone(&self.pc.drops),
            mute_from: self
                .pc
                .down
                .iter()
                .map(|(from, _)| *from)
                .find(|from| *from > self.since),
            lost: self.pc.lost,
            open: Rc::clone(&self.pc.subscriptions),
        }) as Box<dyn EventSource>)
    }

    /// Lo que se lee es de cuando se empieza a leer.
    fn snapshot(&self) -> Result<WfpSnapshot, WfpReason> {
        self.pc.call("leer");
        let filters: Vec<Filter> = self.alive().collect();
        let products = usize::from(!filters.is_empty());
        self.pc.advance(self.pc.read_takes);
        self.answer(WfpSnapshot::new(SnapshotParts {
            providers: vec![provider(); products],
            sublayers: vec![sublayer(); products],
            layers: vec![
                layer(CONNECT_V4, wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                layer(INBOUND_DISCARD, wk::FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD),
            ],
            filters,
        }))
    }

    fn filter_by_id(&self, id: u64) -> Result<Option<Filter>, WfpReason> {
        self.pc.call("preguntar");
        self.answer(self.alive().find(|filter| filter.filter_id == id))
    }
}

struct PcEvents {
    clock: Rc<Cell<Duration>>,
    drops: Rc<RefCell<VecDeque<(Duration, NetEvent)>>>,
    /// Como en Windows: si BFE se va, la suscripción se queda muda, sin decir nada. Lo que ya estaba en la
    /// cola sigue ahí.
    mute_from: Option<Duration>,
    lost: u64,
    open: Rc<Cell<usize>>,
}

impl EventSource for PcEvents {
    fn next(&mut self, timeout: Duration) -> Next {
        let now = self.clock.get();
        let until = now + timeout;
        let mut drops = self.drops.borrow_mut();
        let arrival = drops.front().map(|(at, _)| *at);
        let mute = |at| self.mute_from.is_some_and(|from| from <= at);
        match arrival {
            Some(at) if at <= until && !mute(at) => {
                self.clock.set(at.max(now));
                let (_, event) = drops.pop_front().expect("hay uno");
                Next::Event(Box::new(event))
            }
            _ => {
                self.clock.set(until);
                Next::Timeout
            }
        }
    }

    fn lost(&self) -> u64 {
        self.lost
    }
}

impl Drop for PcEvents {
    fn drop(&mut self) {
        self.open.set(self.open.get() - 1);
    }
}

impl SystemProbe for Pc {
    fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
        Ok(true)
    }
    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        if self.aside.get() && self.untranslated_aside == Some(nt_path) {
            return Ok(None);
        }
        Ok(Some(PathBuf::from(nt_path)))
    }
    fn service_state(&self, _: &str) -> Result<ServiceState, ProbeError> {
        Ok(ServiceState::Missing)
    }
    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        Ok(Vec::new())
    }
    fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        Ok(None)
    }
    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        if !self.aside.get() && self.slow.is_some_and(|slow| path == Path::new(slow)) {
            self.advance(self.identify_takes);
        }
        Ok(Some(ProgramIdentity {
            version: None,
            signature: Signature::Valid {
                signer: Some(format!("v{}", self.file(path).0)),
                source: SignatureSource::Embedded,
            },
        }))
    }
    fn file_stamp(&self, path: &Path) -> Result<Option<FileStamp>, ProbeError> {
        if !self.aside.get() {
            self.call("mirar");
            self.advance(self.stamp_takes);
        }
        let now = self.clock.get();
        let gone = |(app, from, to): &(&str, Duration, Duration)| {
            path == Path::new(app) && (*from..*to).contains(&now)
        };
        if self.missing.iter().any(gone) {
            return Ok(None);
        }
        let (number, changed) = self.file(path);
        Ok(Some(FileStamp {
            volume: 1,
            id: u128::from(number),
            size: 1,
            created: UtcTime(1),
            changed,
        }))
    }
}

/// Lo que cuenta el servicio.
struct Seen<'a> {
    pc: &'a Pc,
    blocks: Vec<Block>,
    health: Vec<Health>,
    /// Si guarda los bloqueos, con su posición en `blocks`, desde 1.
    saves: bool,
    /// Los que ya no tiene la próxima vez que se repitan.
    forgotten: HashSet<u64>,
    repeats: Vec<(u64, UtcTime)>,
    ticks: Vec<Duration>,
    /// Los que ya se han escrito.
    written: usize,
}

#[derive(Debug, Clone, PartialEq)]
struct Block {
    app: String,
    port: Option<u16>,
    filter: Option<String>,
    provider: Option<String>,
    case: Option<Case>,
    count: u64,
    /// Quién firma el programa que se cuenta. `None` si no se sabe.
    signer: Option<String>,
}

impl Listener for Seen<'_> {
    fn explained(&mut self, group: &DropGroup, diagnosis: Diagnosis) -> Option<BlockId> {
        self.pc.call("explicar");
        self.pc.advance(self.pc.explain_takes);
        self.blocks.push(Block {
            app: group.key.app_id.clone().unwrap_or_default(),
            port: group.key.destination.port,
            filter: diagnosis.filter.map(|filter| filter.name),
            provider: diagnosis.provider.map(|provider| provider.name),
            case: diagnosis.case,
            count: group.count,
            signer: match diagnosis.program.identity {
                Some(IdentityStatus::Known(ProgramIdentity {
                    signature: Signature::Valid { signer, .. },
                    ..
                })) => signer,
                _ => None,
            },
        });
        let id = BlockId(self.blocks.len() as u64);
        self.saves.then_some(id)
    }

    fn repeated(&mut self, id: BlockId, time: UtcTime) -> bool {
        self.repeats.push((id.0, time));
        !self.forgotten.remove(&id.0)
    }

    fn tick(&mut self) {
        self.ticks.push(self.pc.clock.get());
        if self.blocks.len() >= self.written + 5 {
            self.written = self.blocks.len();
            self.pc.advance(self.pc.save_takes);
        }
    }

    fn health(&mut self, health: &Health) {
        assert_ne!(self.health.last(), Some(health), "solo se dice si cambia");
        self.health.push(health.clone());
    }
}

impl Seen<'_> {
    fn last_health(&self) -> &Health {
        self.health.last().expect("siempre se dice cómo está")
    }

    fn signers(&self) -> Vec<Option<&str>> {
        self.blocks.iter().map(|b| b.signer.as_deref()).collect()
    }

    fn filters(&self) -> Vec<Option<&str>> {
        self.blocks.iter().map(|b| b.filter.as_deref()).collect()
    }
}

fn provider() -> Provider {
    Provider {
        key: VPN,
        name: "VPN".to_owned(),
        description: String::new(),
        flags: Flags::default(),
        service_name: None,
    }
}

fn sublayer() -> SubLayer {
    SubLayer {
        key: VPN_SUBLAYER,
        name: "Subcapa de la VPN".to_owned(),
        description: String::new(),
        flags: Flags::default(),
        provider_key: Some(VPN),
        weight: 0x9000,
    }
}

fn layer(layer_id: u16, key: Guid) -> LayerInfo {
    LayerInfo {
        key: Key::Guid(key),
        layer_id,
        name: String::new(),
    }
}

fn filter(life: &Life) -> Filter {
    Filter {
        filter_id: life.id,
        key: Key::Guid(Guid::from_u128(u128::from(life.id) << 64)),
        name: life.name.to_owned(),
        description: String::new(),
        flags: Flags::default(),
        provider_key: Some(VPN),
        layer_key: Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        sublayer_key: VPN_SUBLAYER,
        weight: RequestedWeight::Auto,
        effective_weight: 1,
        action: FilterAction::new(ActionType::Block),
        conditions: Vec::new(),
    }
}

fn event(filter_id: u64, app: &str, port: u16) -> NetEvent {
    NetEvent {
        time: UtcTime::from_unix_seconds(1_797_613_014),
        kind: NetEventKind::ClassifyDrop {
            filter_id,
            layer_id: CONNECT_V4,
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
        remote_port: Some(port),
        app_id: Some(app.to_owned()),
        user_sid: None,
        package_sid: None,
    }
}

const JAVA: &str = r"\device\harddiskvolume2\java.exe";
const FLOOD: &str = r"\device\harddiskvolume2\inunda.exe";

// --- Explicar una vez por grupo ---

#[test]
fn una_rafaga_se_explica_una_vez_y_wfp_se_lee_una_vez() {
    let burst = (0..10_000).map(|_| (secs(5), event(OLD_FILTER, JAVA, 443)));
    let other = (0..300).map(|port| (secs(5), event(OLD_FILTER, JAVA, port)));
    let pc = Pc::new(secs(30)).with_drops(burst.chain(other));
    let seen = pc.run();
    assert_eq!(seen.blocks.len(), 301, "un grupo por destino");
    let ports: HashSet<_> = seen.blocks.iter().map(|b| b.port).collect();
    assert_eq!(ports.len(), 301, "cada uno, una vez");
    for block in &seen.blocks {
        assert_eq!(block.filter.as_deref(), Some("de siempre"));
        assert_eq!(block.provider.as_deref(), Some("VPN"));
    }
    assert_eq!(pc.times("leer").len(), 1);
    assert!(pc.times("preguntar").is_empty());
    let health = seen.last_health();
    assert_eq!((health.lost, health.unexplained), (0, 0));
}

/// R08: un escaneo de puertos no hace trabajar al servicio.
#[test]
fn el_ruido_no_pregunta_nada_a_wfp() {
    let scan = (0..5000u16).map(|port| {
        let mut event = event(u64::from(port) + 1000, JAVA, port);
        event.app_id = None;
        event.kind = NetEventKind::ClassifyDrop {
            filter_id: u64::from(port) + 1000,
            layer_id: INBOUND_DISCARD,
            direction: Direction::Inbound,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        };
        (HOUR, event)
    });
    let pc = Pc::new(2 * HOUR).with_drops(scan);
    let seen = pc.run();
    assert!(seen.blocks.is_empty());
    assert_eq!(pc.times("leer").len(), 1, "solo al empezar");
    assert!(pc.times("preguntar").is_empty());
}

// --- Si el filtro existe ---

/// El fallo que `why --watch` tiene entre lectura y lectura: de un filtro nuevo dice que ya no existe.
#[test]
fn de_un_filtro_nuevo_nunca_se_dice_que_ya_no_existe() {
    let mut pc = Pc::new(secs(60));
    let mut drops = Vec::new();
    // Uno nuevo cada poco, también seguidos.
    for i in 0..40u16 {
        let at = secs(5) + millis(300) * u32::from(i);
        pc = pc.with_filter(200 + u64::from(i), "nuevo", at, Duration::MAX);
        drops.push((at + millis(100), event(200 + u64::from(i), JAVA, i)));
    }
    let pc = pc.with_drops(drops);
    let seen = pc.run();
    assert_eq!(seen.filters(), [Some("nuevo"); 40]);
    assert!(
        seen.blocks
            .iter()
            .all(|b| b.provider.as_deref() == Some("VPN"))
    );
}

#[test]
fn los_filtros_que_desaparecen_antes_de_consultarlos_se_juntan() {
    let pc = Pc::new(secs(30))
        .with_filter(200, "breve", secs(5), secs(6))
        .with_filter(201, "breve", secs(5), secs(6))
        .with_drops([
            (secs(7), event(200, JAVA, 443)),
            (secs(7), event(201, JAVA, 443)),
            (secs(7), event(200, JAVA, 443)),
            (secs(8), event(OLD_FILTER, JAVA, 443)),
        ]);
    let seen = pc.run();
    let cases: Vec<_> = seen.blocks.iter().map(|b| b.case).collect();
    assert_eq!(cases.len(), 2, "{:?}", seen.blocks);
    assert_eq!(cases[0], Some(Case::FilterGone));
    assert_ne!(cases[1], Some(Case::FilterGone));
    assert_eq!(pc.times("preguntar").len(), 2, "una vez por filtro");
}

/// R13: el `filterId` caduca. Lo que se supo de un filtro cuando llegó el descarte no se pierde por tener que
/// esperar para explicarlo, aunque la VPN se cierre y se lleve también su subcapa y su proveedor.
#[test]
fn lo_que_desaparece_mientras_espera_se_explica_igual() {
    let mut pc = Pc::new(HOUR)
        .with_filter(200, "breve", secs(5), secs(8))
        .with_drops(
            (0..200)
                .map(|port| (secs(6), event(OLD_FILTER, FLOOD, port)))
                .chain([(secs(7), event(200, JAVA, 443))]),
        );
    pc.filters[0].to = secs(8);
    // Leer WFP deja al servicio sin poder trabajar hasta mucho después.
    pc.read_takes = secs(3);
    let seen = pc.run();
    let java = seen.blocks.iter().find(|b| b.app == JAVA).expect("sale");
    assert_eq!(java.filter.as_deref(), Some("breve"));
    assert_eq!(java.provider.as_deref(), Some("VPN"));
    assert_eq!(seen.blocks.len(), 201);
    assert!(
        seen.blocks
            .iter()
            .all(|b| b.provider.as_deref() == Some("VPN"))
    );
}

// --- Cuándo se lee WFP ---

#[test]
fn en_reposo_no_se_lee_wfp_y_para_explicar_se_lee_lo_de_ahora() {
    let pc = Pc::new(5 * HOUR).with_drops([
        (2 * HOUR, event(OLD_FILTER, JAVA, 1)),
        (2 * HOUR + secs(10), event(OLD_FILTER, JAVA, 2)),
        (4 * HOUR, event(OLD_FILTER, JAVA, 3)),
        (4 * HOUR + secs(10), event(OLD_FILTER, JAVA, 3)),
    ]);
    let seen = pc.run();
    assert_eq!(seen.blocks.len(), 3);
    let reads = pc.times("leer");
    assert_eq!(reads.len(), 3, "{reads:?}");
    assert!(reads[1] >= 2 * HOUR && reads[2] >= 4 * HOUR, "{reads:?}");
}

/// Una VPN que crea un filtro por conexión, en un PC en el que leer WFP cuesta mucho.
#[test]
fn leer_wfp_tiene_un_tope_de_tiempo() {
    let mut pc = Pc::new(HOUR);
    pc.read_takes = millis(500);
    for i in 0..3000u64 {
        pc = pc.with_filter(200 + i, "de la VPN", secs(i), secs(i + 2));
    }
    let drops = (0..3000u64).map(|i| {
        let port = u16::try_from(i).expect("cabe");
        (secs(i) + millis(100), event(200 + i, JAVA, port))
    });
    let pc = pc.with_drops(drops);
    let seen = pc.run();
    let worked = pc.read_takes * u32::try_from(pc.times("leer").len()).expect("cabe");
    assert!(worked <= HOUR / 9, "{worked:?} leyendo en una hora");
    assert_eq!(seen.blocks.len(), 3000);
    assert!(seen.filters().iter().all(|f| *f == Some("de la VPN")));
}

// --- Topes de trabajo ---

/// Todo se explica o se cuenta, el tiempo de trabajo tiene tope y el servicio se para enseguida.
#[test]
fn con_miles_de_programas_el_trabajo_tiene_tope_y_lo_que_falta_se_cuenta() {
    let mut pc = Pc::new(HOUR).with_drops((0..5000u32).map(|i| {
        let app = format!(r"\device\harddiskvolume2\{i}.exe");
        (secs(5), event(OLD_FILTER, &app, 443))
    }));
    pc.explain_takes = millis(50);
    let seen = pc.run();
    let programs: HashSet<_> = seen.blocks.iter().map(|b| b.app.as_str()).collect();
    assert_eq!(programs.len(), seen.blocks.len(), "ninguno, dos veces");
    let unexplained = seen.last_health().unexplained;
    assert!(unexplained > 0, "no caben todos");
    assert_eq!(seen.blocks.len() as u64 + unexplained, 5000);

    let explained = pc.times("explicar");
    for window in [secs(20), secs(100)] {
        for (i, from) in explained.iter().enumerate() {
            let inside = explained[i..].partition_point(|at| *at < *from + window);
            let worked = pc.explain_takes * u32::try_from(inside).expect("cabe");
            let limit = secs(2) + window / 10 + pc.explain_takes;
            assert!(worked <= limit, "{worked:?} en {window:?}");
        }
    }
}

/// Antes de avisar hay que explicar: un programa que inventa miles no puede dejar sin explicar al que está
/// instalado, aunque llegue el último (punto 5 del prompt 27).
#[test]
fn con_miles_de_programas_inventados_se_explica_el_de_uno_instalado() {
    const REAL: &str = r"\device\harddiskvolume2\program files\real\real.exe";
    let invented = (0..5000u32).map(|i| {
        let app = format!(r"\device\harddiskvolume2\{i}.exe");
        (secs(5), event(OLD_FILTER, &app, 443))
    });
    let real = [(secs(5), event(OLD_FILTER, REAL, 443))];
    let mut pc = Pc::new(HOUR).with_drops(invented.chain(real));
    pc.explain_takes = millis(50);
    pc.protected = Protected::new([r"\device\harddiskvolume2\program files\"], []);
    let seen = pc.run();
    assert!(seen.last_health().unexplained > 0, "no caben todos");
    let at = seen.blocks.iter().position(|b| b.app == REAL);
    assert!(at.is_some_and(|at| at < 5), "de los primeros: {at:?}");
}

/// CA7: reintentar sin parar es un aviso y una entrada.
#[test]
fn un_programa_que_reintenta_sin_parar_es_un_aviso_y_una_entrada() {
    let java = |port| NetEvent {
        user_sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
        ..event(OLD_FILTER, JAVA, port)
    };
    let drops = (0..1000u64).map(|i| (secs(5) + millis(500) * i as u32, java(443)));
    let other = [(secs(100), java(80))];
    let pc = Pc::new(secs(700)).with_drops(drops.chain(other));
    let mut sent = Vec::new();
    let mut desk = Desk::new(
        History::open(
            Err(FolderProblem::ForeignOwner),
            Box::new(|| UtcTime::from_unix_seconds(1_797_897_600)),
        ),
        Alerts::open(None),
        Protected::default(),
        || pc.start + pc.clock.get(),
        |delivery| sent.push(delivery),
    );
    pc.listen(&mut desk);
    let page = desk.page(&Viewer::Administrator, "", None, PageLimit::MAX);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].count, 1001);
    drop(desk);
    let shows = sent
        .iter()
        .filter(|d| matches!(d.alert, Alert::Show(_)))
        .count();
    assert_eq!(shows, 1, "{sent:?}");
    assert!(!sent.iter().any(|d| matches!(d.alert, Alert::Many { .. })));
}

/// Un programa que descarta sin parar hacia destinos distintos no deja sin explicar a los demás.
#[test]
fn un_programa_que_inunda_no_retrasa_a_los_demas() {
    let long = format!(r"\device\harddiskvolume2\{}.exe", "x".repeat(30_000));
    for (flood, every) in [(FLOOD, millis(1)), (long.as_str(), millis(10))] {
        let mut drops: Vec<_> = (0u16..)
            .map(|port| (secs(5) + every * u32::from(port), port))
            .take_while(|(at, _)| *at < secs(17))
            .map(|(at, port)| (at, event(OLD_FILTER, flood, port)))
            .collect();
        let middle = drops.partition_point(|(at, _)| *at <= secs(15));
        drops.insert(middle, (secs(15), event(OLD_FILTER, JAVA, 443)));
        let mut pc = Pc::new(secs(17)).with_drops(drops);
        pc.explain_takes = millis(20);
        let seen = pc.run();
        assert!(
            seen.blocks.iter().any(|block| block.app == JAVA),
            "a los 2 s no se ha explicado"
        );
        assert!(seen.last_health().unexplained > 0);
    }
}

/// Revisión de seguridad del prompt 25: otra cuenta (P1), con muchos programas distintos que cuesta mirar (le
/// basta con enlaces a un `.exe` enorme), dejaba para el final los bloqueos de los demás usuarios, o los echaba.
#[test]
fn regresion_los_programas_de_un_usuario_no_retrasan_a_los_de_otro() {
    let by = |user: &str, app: &str| NetEvent {
        user_sid: Some(format!("S-1-5-21-{user}")),
        ..event(OLD_FILTER, app, 443)
    };
    let mut drops: Vec<_> = (0..2000u32)
        .map(|i| {
            let app = format!(r"\device\harddiskvolume2\{i}.exe");
            (secs(5) + millis(10) * i, by("1001", &app))
        })
        .collect();
    // Los de otro usuario, con la lista ya llena.
    let programs = [JAVA, FLOOD];
    drops.splice(1000..1000, programs.map(|app| (secs(15), by("1002", app))));
    let mut pc = Pc::new(secs(120)).with_drops(drops);
    pc.explain_takes = secs(1);
    let seen = pc.run();
    let order: Vec<_> = seen.blocks.iter().map(|b| b.app.as_str()).collect();
    for app in programs {
        assert!(
            order.contains(&app),
            "{app}: ni siquiera sale entre {}",
            order.len()
        );
    }
    assert!(order.len() < 20, "solo ha dado tiempo a unos pocos");
}

/// Un grupo que no cupo tiene otra oportunidad si el programa lo vuelve a intentar.
#[test]
fn lo_que_no_se_explico_se_explica_si_se_repite() {
    let app = |i: u32| format!(r"\device\harddiskvolume2\{i}.exe");
    let burst = (0..5000).map(|i| (secs(5), event(OLD_FILTER, &app(i), 443)));
    let again = (0..5000).map(|i| (HOUR + secs(10) * i, event(OLD_FILTER, &app(i), 443)));
    let pc = Pc::new(20 * HOUR).with_drops(burst.chain(again));
    let seen = pc.run();
    let programs: HashSet<_> = seen.blocks.iter().map(|b| b.app.as_str()).collect();
    assert_eq!(programs.len(), 5000);
}

#[test]
fn se_para_a_mitad_sin_terminar_lo_pendiente() {
    let mut pc = Pc::new(secs(6)).with_drops((0..500).map(|port| {
        let app = format!(r"\device\harddiskvolume2\{port}.exe");
        (secs(5), event(OLD_FILTER, &app, port))
    }));
    pc.explain_takes = millis(100);
    let seen = pc.run();
    let late = pc.clock.get() - pc.stop_at;
    assert!(late <= pc.explain_takes, "tarda {late:?} en parar");
    assert!(!seen.blocks.is_empty() && seen.blocks.len() < 500);
    let unexplained = seen.last_health().unexplained;
    assert_eq!(seen.blocks.len() as u64 + unexplained, 500);
}

/// También mientras espera para volver a intentarlo.
#[test]
fn se_para_enseguida_sin_wfp() {
    let mut pc = Pc::new(secs(100));
    pc.down = vec![(Duration::ZERO, Duration::MAX)];
    let seen = pc.run();
    assert_eq!(pc.clock.get(), pc.stop_at);
    let reason = gone_away();
    assert_eq!(seen.last_health().problem, Some(Problem::Wfp(reason)));
}

// --- WFP deja de responder ---

#[test]
fn si_wfp_no_responde_se_reintenta_con_esperas_crecientes() {
    let mut pc = Pc::new(2 * HOUR).with_drops([
        (secs(5), event(OLD_FILTER, JAVA, 1)),
        (HOUR + secs(200), event(OLD_FILTER, JAVA, 2)),
    ]);
    pc.down = vec![(secs(100), HOUR)];
    let seen = pc.run();
    let ports: Vec<_> = seen.blocks.iter().map(|b| b.port).collect();
    assert_eq!(ports, [Some(1), Some(2)], "vuelve a recibir");

    let tries = pc.times("conectar");
    // Nadie avisa de que la suscripción se ha quedado muda: se comprueba.
    assert!(tries[1] <= secs(140), "tarda en darse cuenta: {tries:?}");
    let waits: Vec<_> = tries[1..].windows(2).map(|t| t[1] - t[0]).collect();
    assert!(waits[0] <= secs(5), "{waits:?}");
    assert!(waits.windows(2).all(|w| w[0] <= w[1]), "{waits:?}");
    let longest = *waits.last().expect("varios intentos");
    assert!(longest > waits[0] && longest <= secs(120), "{waits:?}");
    assert!(tries.last().expect("hay") < &(HOUR + secs(121)));

    let problems: Vec<_> = seen.health.iter().map(|h| h.problem.is_some()).collect();
    assert_eq!(problems, [false, true, false]);
}

/// Si se cae una y otra vez nada más conectar, tampoco se insiste sin parar.
#[test]
fn si_wfp_se_cae_nada_mas_conectar_las_esperas_tambien_crecen() {
    let mut pc = Pc::new(HOUR);
    pc.down = (0..36_000u32)
        .map(|i| (millis(100) * i, millis(100) * i + millis(10)))
        .collect();
    pc.run();
    assert!(
        pc.times("conectar").len() < 100,
        "{}",
        pc.times("conectar").len()
    );
}

/// BFE da otros números a los filtros cuando vuelve: un descarte de antes no se explica con uno de después, ni
/// se junta con los suyos.
#[test]
fn los_numeros_de_antes_de_un_corte_no_valen_despues() {
    let cut = secs(7);
    let mut pc = Pc::new(HOUR)
        .with_filter(200, "el que no se supo", secs(4), cut)
        .with_filter(200, "otro con su número", secs(8), Duration::MAX)
        .with_drops([
            (secs(5), event(OLD_FILTER, JAVA, 1)),
            // Mientras se explica este, BFE se cae con el siguiente ya en la cola.
            (cut - micros(600), event(OLD_FILTER, JAVA, 2)),
            (cut - micros(300), event(200, JAVA, 3)),
            (HOUR / 2, event(200, JAVA, 1)),
            (HOUR / 2, event(200, JAVA, 3)),
        ]);
    pc.down = vec![(cut, secs(8))];
    let seen = pc.run();
    let blocks: Vec<_> = seen
        .blocks
        .iter()
        .map(|b| (b.port, b.filter.as_deref()))
        .collect();
    let (old, new) = (Some("de siempre"), Some("otro con su número"));
    assert_eq!(
        blocks,
        [
            (Some(1), old),
            (Some(2), old),
            (Some(1), new),
            (Some(3), new)
        ]
    );
    assert!(
        seen.blocks.iter().all(|b| b.count == 1),
        "{:?}",
        seen.blocks
    );
    assert_eq!(seen.last_health().unexplained, 1);
}

/// Lo que ya se sabía explicar se explica aunque WFP se vaya; lo demás se cuenta.
#[test]
fn un_corte_no_pierde_lo_que_ya_se_sabe() {
    let cut = secs(5);
    let mut pc = Pc::new(secs(60)).with_drops(
        (0..10)
            .map(|port| (cut - micros(600), event(OLD_FILTER, JAVA, port)))
            .chain([(cut - micros(300), event(900, JAVA, 443))]),
    );
    pc.down = vec![(cut, secs(6))];
    let seen = pc.run();
    assert_eq!(seen.filters(), [Some("de siempre"); 10]);
    assert_eq!(seen.last_health().unexplained, 1);
}

#[test]
fn los_descartes_perdidos_se_cuentan_entre_todas_las_suscripciones() {
    let mut pc = Pc::new(HOUR);
    pc.lost = 7;
    pc.down = vec![(secs(100), secs(110))];
    assert_eq!(pc.run().last_health().lost, 14);
}

// --- La recogida de eventos ---

#[test]
fn si_la_recogida_esta_apagada_se_anota_y_se_enciende() {
    let pc = Pc::new(secs(10));
    pc.collecting.set(false);
    let seen = pc.run();
    assert!(pc.collecting.get());
    let calls: Vec<_> = pc.calls.borrow().iter().map(|(_, what)| *what).collect();
    // Primero se anota: si el servicio se corta entre medias, no queda encendida sin saberlo.
    assert_eq!(
        calls,
        ["conectar", "anotar", "encender", "suscribirse", "leer"]
    );
    assert_eq!(seen.last_health().collecting, Some(true));
}

#[test]
fn si_ya_estaba_encendida_no_se_toca_ni_se_anota() {
    let pc = Pc::new(HOUR);
    pc.run();
    assert!(pc.times("anotar").is_empty() && pc.times("encender").is_empty());
}

#[test]
fn si_otro_la_apaga_se_vuelve_a_encender() {
    let pc = Pc::new(HOUR);
    pc.turned_off_at.set(Some(secs(1000)));
    pc.run();
    assert!(pc.collecting.get());
    let on = pc.times("encender");
    assert_eq!(on.len(), 1);
    assert!((secs(1000)..secs(1060)).contains(&on[0]), "{on:?}");
}

/// Sin la nota no se podría dejar como estaba al desinstalar.
#[test]
fn si_no_se_puede_anotar_no_se_enciende_y_se_dice() {
    let mut pc = Pc::new(secs(10));
    pc.note_fails = true;
    pc.collecting.set(false);
    let seen = pc.run();
    assert!(!pc.collecting.get());
    assert!(pc.times("encender").is_empty());
    assert_eq!(seen.last_health().collecting, Some(false));
}

// --- Lo que se repite, para el historial (R13) ---

/// Cada descarte cuenta una vez: los de antes de explicarlo, con la explicación, y los demás, uno a uno.
#[test]
fn cada_repeticion_se_dice_con_su_hora() {
    let at = |seconds: i64, event: NetEvent| NetEvent {
        time: UtcTime::from_unix_seconds(1_797_613_014 + seconds),
        ..event
    };
    let drops = [
        (secs(5), at(0, event(OLD_FILTER, JAVA, 1))),
        (secs(5), at(1, event(OLD_FILTER, JAVA, 1))),
        (secs(6), at(2, event(OLD_FILTER, FLOOD, 1))),
        (secs(7), at(3, event(OLD_FILTER, JAVA, 1))),
        // El reloj ha ido hacia atrás.
        (secs(8), at(-9, event(OLD_FILTER, JAVA, 1))),
        (secs(9), at(5, event(OLD_FILTER, FLOOD, 1))),
    ];
    let pc = Pc::new(secs(20)).with_drops(drops);
    let seen = pc.run();
    let counts: Vec<_> = seen.blocks.iter().map(|b| b.count).collect();
    assert_eq!(counts, [2, 1]);
    let hour = |seconds: i64| UtcTime::from_unix_seconds(1_797_613_014 + seconds);
    assert_eq!(seen.repeats, [(1, hour(3)), (1, hour(-9)), (2, hour(5))]);
}

#[test]
fn lo_que_no_se_guarda_no_se_dice_que_se_repite() {
    let drops = (5..10).map(|at| (secs(at), event(OLD_FILTER, JAVA, 1)));
    let pc = Pc::new(secs(20)).with_drops(drops);
    let seen = pc.run_with(false, []);
    assert_eq!((seen.blocks.len(), seen.repeats.len()), (1, 0));
}

/// Si el historial ya no lo tiene, se vuelve a explicar.
#[test]
fn lo_que_ya_no_esta_en_el_historial_se_vuelve_a_explicar() {
    let drops = (5..10).map(|at| (secs(at), event(OLD_FILTER, JAVA, 1)));
    let pc = Pc::new(secs(20)).with_drops(drops);
    let seen = pc.run_with(true, [1]);
    assert_eq!(seen.blocks.len(), 2);
    let ids: Vec<_> = seen.repeats.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, [1, 2, 2]);
}

/// Los números de un corte no se confunden con los de después: la tabla de grupos empieza de cero.
#[test]
fn despues_de_un_corte_las_repeticiones_son_de_su_bloqueo() {
    let mut pc = Pc::new(HOUR).with_drops([
        (secs(5), event(OLD_FILTER, JAVA, 1)),
        (secs(6), event(OLD_FILTER, JAVA, 1)),
        (secs(200), event(OLD_FILTER, FLOOD, 1)),
        (secs(201), event(OLD_FILTER, JAVA, 1)),
        (secs(202), event(OLD_FILTER, FLOOD, 1)),
    ]);
    pc.down = vec![(secs(100), secs(110))];
    let seen = pc.run();
    let apps: Vec<_> = seen.blocks.iter().map(|b| b.app.as_str()).collect();
    assert_eq!(apps, [JAVA, FLOOD, JAVA]);
    let ids: Vec<_> = seen.repeats.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, [1, 2]);
}

/// Revisión de seguridad del prompt 26: escribir el historial también es trabajo, y lo provoca cualquiera con
/// programas distintos. Como mucho, un 10 % de un núcleo y los 2 s ahorrados (R35).
#[test]
fn regresion_escribir_el_historial_cuenta_en_el_tope_de_trabajo() {
    let mut pc = Pc::new(secs(105)).with_drops((0..20_000u32).map(|i| {
        let app = format!(r"\device\harddiskvolume2\{i}.exe");
        (secs(5) + millis(5) * i, event(OLD_FILTER, &app, 443))
    }));
    pc.explain_takes = millis(10);
    pc.save_takes = millis(100);
    let seen = pc.run();
    let blocks = u32::try_from(seen.blocks.len()).expect("cabe");
    let worked = pc.explain_takes * blocks + pc.save_takes * (blocks / 5);
    assert!(blocks > 100, "{blocks}");
    assert!(worked <= secs(13), "{worked:?} de trabajo en 100 s");
}

/// Lo que se escribe por tandas no espera a que haya otro bloqueo, tampoco sin WFP.
#[test]
fn avisa_a_menudo_aunque_no_pase_nada() {
    let mut pc = Pc::new(HOUR);
    pc.down = vec![(HOUR / 2, Duration::MAX)];
    let seen = pc.run();
    let gaps = seen.ticks.windows(2).map(|t| t[1] - t[0]);
    assert!(gaps.max().expect("varios") <= secs(60));
    assert!(seen.ticks.last().expect("hay") >= &(HOUR - secs(60)));
}

/// CA7 y CA8 con el historial de verdad: mil intentos, hacia varios sitios, son una entrada.
#[test]
fn mil_intentos_son_una_entrada_del_historial() {
    use crate::history::{History, Viewer};
    use rewall_ipc::PageLimit;
    use rewall_model::FolderProblem;

    let drops = (0..1000u16).map(|i| {
        let time = secs(5) + millis(100) * u32::from(i);
        (time, event(OLD_FILTER, JAVA, 1 + i % 3))
    });
    let pc = Pc::new(HOUR).with_drops(drops);
    let clock = || UtcTime::from_unix_seconds(1_797_613_014);
    let mut history = History::open(Err(FolderProblem::ForeignOwner), Box::new(clock));
    pc.listen(&mut history);
    let page = history.page(&Viewer::Administrator, None, PageLimit::MAX);
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].count, 1000);
}

// --- Auditoría de la fase 2 ---

/// Un descarte que es ruido: de entrada, en la capa de lo que Windows tira.
fn noise() -> NetEvent {
    let mut noise = event(OLD_FILTER, JAVA, 137);
    noise.app_id = None;
    noise.kind = NetEventKind::ClassifyDrop {
        filter_id: OLD_FILTER,
        layer_id: INBOUND_DISCARD,
        direction: Direction::Inbound,
        is_loopback: false,
        reauth_reason: 0,
        original_profile: 0,
        current_profile: 0,
    };
    noise
}

/// X-4a3afc4cb4: con descartes sin pausa, los avisos y el historial no esperan a que pare.
#[test]
fn con_descartes_sin_parar_los_avisos_y_el_historial_no_esperan() {
    let drops = (0..200u32).map(|i| (secs(1) + millis(100) * i, noise()));
    let pc = Pc::new(secs(30)).with_drops(drops);
    let seen = pc.run();
    let during: Vec<_> = seen
        .ticks
        .iter()
        .filter(|at| (secs(1)..secs(21)).contains(at))
        .collect();
    let mut last = secs(1);
    for at in during.into_iter().chain([&secs(21)]) {
        assert!(
            *at - last <= secs(1),
            "sin avisar desde {last:?} hasta {at:?}"
        );
        last = *at;
    }
}

/// F-b8df06e5cd: la identidad es la del archivo que había al descartar, no la del que haya al explicar.
#[test]
fn un_archivo_puesto_despues_del_descarte_no_le_da_su_identidad() {
    // El descarte del segundo 3 llega en el 5, y en el 4 ya han puesto otro.
    let mut pc =
        Pc::new(secs(30)).with_drops([(secs(5), event_at(secs(3), OLD_FILTER, JAVA, 443))]);
    pc.swaps = vec![swap(JAVA, secs(4), clock_at(secs(4)))];
    assert_eq!(pc.run().signers(), [None]);
}

/// F-b8df06e5cd: tampoco si al nuevo le ponen horas de antes, cambiándolo mientras espera.
#[test]
fn un_archivo_cambiado_mientras_espera_no_le_da_su_identidad() {
    let mut pc = Pc::new(secs(30))
        .with_filter(200, "nuevo", secs(4), Duration::MAX)
        .with_drops([(secs(5), event_at(secs(5), 200, JAVA, 443))]);
    // Explicarlo espera a que se vuelva a leer WFP, del segundo 5 al 7.
    pc.read_takes = secs(2);
    pc.swaps = vec![swap(JAVA, secs(6), UtcTime(1))];
    assert_eq!(pc.run().signers(), [None]);
}

/// X-ab048f6883: lo que se repite desde otro archivo no se suma al anterior: se explica aparte.
#[test]
fn lo_que_se_repite_desde_otro_archivo_se_vuelve_a_explicar() {
    let mut pc = Pc::new(secs(90)).with_drops([
        (secs(5), event_at(secs(5), OLD_FILTER, JAVA, 443)),
        (secs(20), event_at(secs(20), OLD_FILTER, JAVA, 443)),
        (secs(70), event_at(secs(70), OLD_FILTER, JAVA, 443)),
    ]);
    pc.swaps = vec![swap(JAVA, secs(60), clock_at(secs(60)))];
    let seen = pc.run();
    assert_eq!(seen.signers(), [Some("v0"), Some("v1")]);
    assert_eq!(seen.repeats, [(1, clock_at(secs(20)))]);
}

/// F-ba7b69b7d6: leer un programa grande no deja de recibir los descartes de los demás.
#[test]
fn mientras_se_lee_un_programa_se_sigue_recibiendo() {
    let mut pc = Pc::new(secs(90))
        .with_filter(200, "breve", secs(5), secs(10))
        .with_drops([
            (secs(5), event_at(secs(5), OLD_FILTER, FLOOD, 1)),
            (secs(6), event_at(secs(6), 200, JAVA, 443)),
        ]);
    pc.slow = Some(FLOOD);
    pc.identify_takes = secs(30);
    let seen = pc.run();
    assert_eq!(pc.times("preguntar"), [secs(6)]);
    assert_eq!(seen.filters(), [Some("de siempre"), Some("breve")]);
    assert_eq!(seen.signers(), [Some("v0"), Some("v0")]);
}

// --- Lo que encontró la revisión de esos arreglos ---

/// Mirar el archivo no puede dejar sin explicar lo de los demás: ni a cada descarte ni a cuenta de explicar.
#[test]
fn una_inundacion_no_hace_mirar_el_archivo_cada_vez_ni_retrasa_a_los_demas() {
    let flood = (0..2000u16).map(|port| (secs(5), event(OLD_FILTER, FLOOD, port)));
    let java = [(secs(30), event(OLD_FILTER, JAVA, 443))];
    let mut pc = Pc::new(secs(90)).with_drops(flood.chain(java));
    pc.stamp_takes = millis(5);
    let seen = pc.run();
    assert!(seen.blocks.iter().any(|b| b.app == JAVA));
    let last = *pc.times("explicar").last().expect("se explica");
    assert!(last < secs(31), "{last:?}");
    let looks = pc.times("mirar").len();
    assert!(looks <= 4, "{looks} veces");
}

/// Si al recibir el descarte no había archivo, el que aparezca después no es el que se bloqueó, tenga las horas
/// que tenga.
#[test]
fn el_archivo_que_aparece_despues_de_recibir_no_da_su_identidad() {
    let mut pc = Pc::new(secs(30))
        .with_filter(200, "nuevo", secs(4), Duration::MAX)
        .with_drops([(secs(5), event_at(secs(5), 200, JAVA, 443))]);
    pc.read_takes = secs(2);
    pc.missing = vec![(JAVA, secs(4), secs(6))];
    pc.swaps = vec![swap(JAVA, secs(6), UtcTime(1))];
    assert_eq!(pc.run().signers(), [None]);
}

/// Lo que no se traduce al leer aparte no se lee después en el hilo que recibe, sin comprobarlo.
#[test]
fn sin_ruta_al_leer_aparte_no_se_lee_en_el_hilo_que_recibe() {
    let mut pc = Pc::new(secs(30)).with_drops([(secs(5), event(OLD_FILTER, JAVA, 443))]);
    pc.untranslated_aside = Some(JAVA);
    assert_eq!(pc.run().signers(), [None]);
}

/// Lo que se miró antes de un descarte no vale para él: en la ruta puede haber ya otro archivo.
#[test]
fn lo_mirado_antes_de_un_descarte_no_vale_para_el() {
    let mut pc = Pc::new(secs(30)).with_drops([
        (secs(10), event_at(secs(10), OLD_FILTER, JAVA, 443)),
        (
            millis(10_500),
            event_at(millis(10_500), OLD_FILTER, JAVA, 443),
        ),
    ]);
    pc.swaps = vec![swap(JAVA, millis(10_200), clock_at(millis(10_200)))];
    let seen = pc.run();
    assert_eq!(seen.signers(), [Some("v0"), Some("v1")]);
    assert!(seen.repeats.is_empty());
}
