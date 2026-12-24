//! Vigilar los descartes: recibirlos, separar el ruido, agruparlos y explicar cada grupo una vez, antes de
//! que caduque lo que dice de él WFP (R13).
//!
//! - **Recibir va antes que explicar.** Explicar tarda (hay que mirar el programa y su firma) y la cola de
//!   la suscripción tiene tope: lo que se recibe espera su turno en [`Waiting`], por turnos entre programas, y
//!   la identidad se lee aparte ([`Identifier`]) mientras se sigue recibiendo.
//! - **De un filtro solo se dice que ya no existe si WFP lo ha dicho después del descarte** ([`State`]).
//! - **El trabajo tiene tope** ([`Effort`]): cualquiera puede provocar descartes sin parar.
//! - **Si WFP deja de responder**, se vuelve a empezar con esperas crecientes. Windows no avisa de que una
//!   suscripción se ha quedado muda, así que se comprueba cada [`CHECK_EVERY`]. Eso pasa si BFE se cae: si
//!   alguien lo para, Windows para antes ReWALL, que depende de él, y no lo vuelve a arrancar después.
//! - **Lo que se pierde se cuenta** y se dice ([`Health`]).
//!
//! El sistema está detrás de [`System`] y [`Wfp`], para probarlo con uno falso; [`LiveSystem`] es el de
//! verdad.

mod effort;
mod identify;
mod live;
mod state;
mod waiting;

use std::collections::HashMap;
use std::hash::{BuildHasher as _, RandomState};
use std::time::{Duration, Instant};

use rewall_diag::{
    Diagnosis, DropGroup, DropGroups, Grouped, RenewedProbe, classify_event, explain_event,
};
use rewall_ipc::BlockId;
use rewall_model::{Filter, NetEvent, SystemProbe, UtcTime, WfpReason, WfpSnapshot};
use rewall_sys::service::ServiceError;
use rewall_sys::wfp::{EventSource, Next};

use effort::Effort;
use identify::Prepared;
pub use identify::{Identified, Identifier, Request, Seen, identify};
pub use live::LiveSystem;
use state::State;
use waiting::Waiting;

use crate::protected::Protected;

/// Los grupos que se recuerdan, para no explicarlos otra vez, y lo que ocupan. Uno normal ocupa 1 o 2 KiB.
/// Mucho menos que en `why --watch`: el servicio está siempre en marcha (R35).
const MAX_GROUPS: usize = 1024;
const MAX_GROUP_BYTES: usize = 4 * 1024 * 1024;

/// Lo que se espera a un descarte antes de mirar si hay que parar. WFP los entrega por lotes de un segundo.
const POLL: Duration = Duration::from_millis(500);

/// Los descartes que se reciben seguidos antes de explicar uno: casi siempre, todos los que esperan.
const IN_A_ROW: u32 = 1024;

/// Lo que se espera una identidad nada más pedirla (casi siempre ya se sabe), lo que se deja de esperar
/// descartes mientras se lee una y lo que se le da al acabarse la sesión.
const QUICK: Duration = Duration::from_millis(2);
const WHILE_READING: Duration = Duration::from_millis(20);
const LAST_READ: Duration = Duration::from_secs(2);

/// Lo que vale lo mirado del archivo de un programa, y de cuántos se recuerda: una inundación de descartes no
/// hace abrirlo cada vez.
const RECHECK: Duration = Duration::from_secs(1);
const MAX_LOOKED: usize = MAX_GROUPS;

/// Cada cuánto se comprueba que WFP responde y que la recogida de eventos sigue encendida.
const CHECK_EVERY: Duration = Duration::from_secs(30);

/// Lo que se espera para volver a conectar con WFP: cada vez el doble, hasta la última.
const FIRST_RETRY: Duration = Duration::from_secs(1);
const LAST_RETRY: Duration = Duration::from_secs(60);

/// El sistema, para el servicio.
pub trait System {
    fn connect(&self) -> Result<Box<dyn Wfp + '_>, WfpReason>;
    fn probe(&self) -> &dyn SystemProbe;
    fn identifier(&self) -> Box<dyn Identifier + '_>;
    /// Las carpetas de los programas instalados, para los turnos de explicar.
    fn protected(&self) -> Protected {
        Protected::default()
    }
    /// Apunta que la recogida de eventos estaba apagada, para dejarla así al desinstalar.
    fn note_collection_was_off(&self) -> Result<(), ServiceError>;
    fn now(&self) -> Instant;
    /// La hora del reloj, la misma con la que WFP fecha los descartes.
    fn utc_now(&self) -> UtcTime;
    /// Espera como mucho `limit` a que Windows pida parar. `true` si ya lo ha pedido.
    fn wait_stop(&self, limit: Duration) -> bool;
}

/// Una sesión con WFP. Si BFE se cae, no vale más: hay que abrir otra.
pub trait Wfp {
    /// Si WFP recoge los eventos de red; `None` si no lo dice.
    fn is_collecting(&self) -> Result<Option<bool>, WfpReason>;
    fn start_collecting(&self) -> Result<(), WfpReason>;
    fn subscribe(&self) -> Result<Box<dyn EventSource>, WfpReason>;
    fn snapshot(&self) -> Result<WfpSnapshot, WfpReason>;
    /// `None` si no existe en este momento.
    fn filter_by_id(&self, filter_id: u64) -> Result<Option<Filter>, WfpReason>;
}

/// A quién se lo cuenta el servicio.
pub trait Listener {
    /// Un bloqueo nuevo, ya explicado. Devuelve el número con el que lo guarda, si lo guarda.
    fn explained(&mut self, group: &DropGroup, diagnosis: Diagnosis) -> Option<BlockId>;
    /// Un descarte más, a esa hora, de un bloqueo que ya guardó. `false` si ya no lo tiene: si se repite, se
    /// vuelve a explicar.
    fn repeated(&mut self, id: BlockId, time: UtcTime) -> bool;
    /// Cada poco tiempo, haya bloqueos o no.
    fn tick(&mut self) {}
    /// Cómo está el servicio. Solo cuando cambia.
    fn health(&mut self, health: &Health);
}

/// Cómo está el servicio.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Health {
    /// Por qué no se reciben descartes ahora.
    pub problem: Option<Problem>,
    /// Si WFP recoge los eventos de red. `None` si no se sabe.
    pub collecting: Option<bool>,
    /// Los descartes que no cupieron en la cola.
    pub lost: u64,
    /// Los bloqueos que se recibieron y no se han podido explicar: no cabían, o WFP dejó de responder.
    pub unexplained: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    Wfp(WfpReason),
    /// La suscripción se cerró.
    Closed,
}

impl From<WfpReason> for Problem {
    fn from(reason: WfpReason) -> Self {
        Self::Wfp(reason)
    }
}

/// Vigila los descartes y se los cuenta a `listener` hasta que Windows pide parar.
pub fn watch(system: &dyn System, listener: &mut dyn Listener) {
    let now = system.now();
    let mut watcher = Watcher {
        system,
        listener,
        probe: RenewedProbe::new(system.probe(), now),
        effort: Effort::new(now),
        health: Health::default(),
        told: None,
    };
    let mut wait = FIRST_RETRY;
    loop {
        let since = system.now();
        let end = watcher.session();
        watcher.health.problem = end.err();
        watcher.tell();
        watcher.tick();
        if watcher.health.problem.is_none() {
            return;
        }
        // Si se cae nada más conectar, la espera sigue creciendo.
        if system.now().saturating_duration_since(since) >= LAST_RETRY {
            wait = FIRST_RETRY;
        }
        if system.wait_stop(wait) {
            return;
        }
        wait = (wait * 2).min(LAST_RETRY);
    }
}

struct Watcher<'a> {
    system: &'a dyn System,
    listener: &'a mut dyn Listener,
    probe: RenewedProbe<'a>,
    effort: Effort,
    health: Health,
    told: Option<Health>,
}

/// Lo que vale mientras WFP no se reinicie: después, los filtros tienen otros números.
struct Session<'w> {
    wfp: &'w dyn Wfp,
    events: Box<dyn EventSource>,
    state: State,
    groups: DropGroups,
    waiting: Waiting,
    /// Con qué número se guardó cada grupo ya explicado.
    saved: HashMap<u64, BlockId>,
    /// Con qué archivo estaba la ruta de cada grupo al recibir su primer descarte.
    files: HashMap<u64, Seen>,
    /// Lo último que se miró de cada programa, y cuándo, por un resumen de su ruta, que puede ser larguísima.
    looked: HashMap<u64, (Instant, UtcTime, Seen)>,
    hasher: RandomState,
    identifier: Box<dyn Identifier + 'w>,
    /// El grupo cuya identidad se está leyendo, con su número.
    identifying: Option<(u64, DropGroup)>,
}

impl Watcher<'_> {
    /// `Ok` si hay que parar.
    fn session(&mut self) -> Result<(), Problem> {
        let wfp = self.system.connect()?;
        self.keep_collecting(&*wfp)?;
        // Antes de leer el estado: así no se escapa nada entre medias.
        let events = wfp.subscribe()?;
        let now = self.system.now();
        let state = State::read(&*wfp, now);
        self.effort.worked(now, self.system.now());
        let mut session = Session {
            wfp: &*wfp,
            events,
            state: state?,
            groups: DropGroups::with_limits(MAX_GROUPS, MAX_GROUP_BYTES),
            waiting: Waiting::protecting(self.system.protected()),
            saved: HashMap::new(),
            files: HashMap::new(),
            looked: HashMap::new(),
            hasher: RandomState::new(),
            identifier: self.system.identifier(),
            identifying: None,
        };
        self.health.problem = None;
        let lost_before = self.health.lost;
        let end = self.receive_all(&mut session, lost_before);
        if end.is_err() {
            self.explain_what_is_known(&mut session);
        }
        let reading = usize::from(session.identifying.is_some());
        self.unexplained(session.waiting.len() + reading);
        self.health.lost = lost_before.saturating_add(session.events.lost());
        end
    }

    /// La recogida de eventos, encendida. Es de todo el PC: solo se enciende si se puede apuntar que estaba
    /// apagada.
    fn keep_collecting(&mut self, wfp: &dyn Wfp) -> Result<(), WfpReason> {
        self.health.collecting = wfp.is_collecting()?;
        if self.health.collecting == Some(false) && self.system.note_collection_was_off().is_ok() {
            wfp.start_collecting()?;
            self.health.collecting = Some(true);
        }
        Ok(())
    }

    fn receive_all(&mut self, session: &mut Session, lost_before: u64) -> Result<(), Problem> {
        let mut check_at = self.system.now() + CHECK_EVERY;
        let mut in_a_row = 0;
        // Cuándo se avisó y se escribió por última vez.
        let mut ticked_at = self.system.now();
        while !self.system.wait_stop(Duration::ZERO) {
            let now = self.system.now();
            if now >= check_at {
                self.keep_collecting(session.wfp)?;
                check_at = now + CHECK_EVERY;
            }
            let wait = if session.identifying.is_some() {
                WHILE_READING
            } else if session.waiting.len() == 0 {
                POLL
            } else {
                self.effort.rest(now).min(POLL)
            };
            match session.events.next(wait) {
                Next::Event(event) => {
                    self.receive(session, *event)?;
                    in_a_row += 1;
                    // Sin pausas no se deja para luego: lo que espera cada uno no depende de los demás.
                    let late = self.system.now().saturating_duration_since(ticked_at) >= POLL;
                    if in_a_row < IN_A_ROW && !late {
                        continue;
                    }
                }
                Next::Timeout => {}
                Next::Closed => return Err(Problem::Closed),
            }
            in_a_row = 0;
            self.explain_next(session)?;
            self.health.lost = lost_before.saturating_add(session.events.lost());
            self.tell();
            self.tick();
            ticked_at = self.system.now();
        }
        Ok(())
    }

    fn receive(&mut self, session: &mut Session, event: NetEvent) -> Result<(), WfpReason> {
        let class = classify_event(&event, session.state.snapshot());
        if !class.is_relevant() {
            return Ok(());
        }
        let mut gone = false;
        if !session.groups.contains(&event, class)
            && let Some(filter_id) = event.filter_id()
        {
            // Ahora: puede desaparecer mientras espera.
            gone = session
                .state
                .is_gone(session.wfp, filter_id)
                .inspect_err(|_| self.unexplained(1))?;
        }
        let time = event.time;
        // Por si hay que explicarlo otra vez.
        let again = event.clone();
        match session.groups.add_classified(event, class, gone) {
            Grouped::Repeated(i) => {
                // Si aún no se ha explicado, irá con las veces que lleve entonces.
                if let Some(number) = session.groups.number(i)
                    && let Some(id) = session.saved.get(&number).copied()
                {
                    if self.is_other_file(session, number, again.app_id.as_deref(), time) {
                        // Lo de ahora no es de lo que ya se explicó: es un grupo nuevo (X-ab048f6883).
                        session.saved.remove(&number);
                        session.files.remove(&number);
                        session.groups.forget(number);
                        return self.receive(session, again);
                    }
                    if !self.listener.repeated(id, time) {
                        session.saved.remove(&number);
                        session.groups.forget(number);
                    }
                }
            }
            Grouped::Dropped => self.unexplained(1),
            Grouped::New(i) => {
                let group = session.groups.groups().get(i);
                if let (Some(group), Some(number)) = (group, session.groups.number(i)) {
                    let group = group.clone();
                    // Ahora: en la ruta puede haber otro archivo cuando le toque explicarse.
                    let seen = self.look_at(session, group.key.app_id.as_deref(), time);
                    if session.files.len() >= 2 * MAX_GROUPS {
                        let groups = &session.groups;
                        session.files.retain(|n, _| groups.by_number(*n).is_some());
                    }
                    session.files.insert(number, seen);
                    for out in session.waiting.push(number, group) {
                        // Olvidado, si se repite tiene otra oportunidad.
                        session.groups.forget(out);
                        session.files.remove(&out);
                        self.unexplained(1);
                    }
                }
            }
        }
        Ok(())
    }

    /// Si la ruta del grupo ya no tiene el archivo de su primer descarte.
    fn is_other_file(
        &mut self,
        session: &mut Session,
        number: u64,
        app: Option<&str>,
        time: UtcTime,
    ) -> bool {
        let Some(before) = session.files.get(&number).copied() else {
            return false;
        };
        self.look_at(session, app, time) != before
    }

    /// Con qué archivo está la ruta NT `app`, para un descarte de la hora `drop`. Vale lo que se miró después de
    /// él y hace menos de [`RECHECK`]: WFP los entrega por lotes, así que una inundación hace una mirada por lote.
    /// Lo hace quien recibe, que no espera su turno: no se cobra al trabajo de explicar, o lo dejaría sin hacer.
    fn look_at(&mut self, session: &mut Session, app: Option<&str>, drop: UtcTime) -> Seen {
        let app = app?;
        let key = session.hasher.hash_one(app);
        let now = self.system.now();
        if let Some((at, clock, seen)) = session.looked.get(&key)
            && *clock > drop
            && now.saturating_duration_since(*at) < RECHECK
        {
            return *seen;
        }
        // La hora, antes de mirar: de un descarte que pase mientras tanto, no vale.
        let clock = self.system.utc_now();
        let probe = self.probe.at(now);
        let path = probe.nt_to_dos_path(app).ok().flatten();
        let seen = path.and_then(|path| probe.file_stamp(&path).ok());
        if session.looked.len() >= MAX_LOOKED {
            session.looked.clear();
        }
        session.looked.insert(key, (now, clock, seen));
        seen
    }

    /// Explica el grupo al que le toca, si queda tiempo de trabajo: primero pide su identidad y, cuando está, lo
    /// explica. Sin ninguno, suelta lo que ya no vale.
    fn explain_next(&mut self, session: &mut Session) -> Result<(), WfpReason> {
        self.explain_identified(session, Duration::ZERO);
        if session.identifying.is_some() {
            return Ok(());
        }
        let now = self.system.now();
        let Some(next) = session.waiting.peek() else {
            session.state.forget_if_old(now);
            self.probe.at(now);
            return Ok(());
        };
        if !self.effort.rest(now).is_zero() {
            return Ok(());
        }
        if !session.state.is_enough_for(next, now) {
            let read = session
                .state
                .refresh(session.wfp, now, session.waiting.filters());
            self.effort.worked(now, self.system.now());
            read?;
        }
        if let Some((number, group)) = session.waiting.pop() {
            self.identify(session, number, group);
            self.explain_identified(session, QUICK);
        }
        Ok(())
    }

    /// Pide la identidad del grupo. Sin programa, no hay que leer nada.
    fn identify(&mut self, session: &mut Session, number: u64, group: DropGroup) {
        let Some(app) = &group.key.app_id else {
            self.explain(session, number, &group, None);
            return;
        };
        session.identifier.start(Request {
            nt_path: app.clone(),
            since: group.first_seen,
            seen: session.files.get(&number).copied().flatten(),
        });
        session.identifying = Some((number, group));
    }

    /// Explica el grupo cuya identidad se pidió, si llega antes de `limit`.
    fn explain_identified(&mut self, session: &mut Session, limit: Duration) {
        if session.identifying.is_none() {
            return;
        }
        let Some(done) = session.identifier.finished(limit) else {
            return;
        };
        if let Some((number, group)) = session.identifying.take() {
            let now = self.system.now();
            let from = now.checked_sub(done.took).unwrap_or(now);
            self.effort.worked(from, now);
            self.explain(session, number, &group, Some(&done));
        }
    }

    fn explain(
        &mut self,
        session: &mut Session,
        number: u64,
        group: &DropGroup,
        done: Option<&Identified>,
    ) {
        let start = self.system.now();
        // Con lo que haya sumado mientras esperaba.
        let group = session.groups.by_number(number).unwrap_or(group);
        let probe = self.probe.at(start);
        let snapshot = session.state.snapshot();
        let diagnosis = match done {
            Some(done) => {
                let prepared = Prepared { inner: probe, done };
                explain_event(snapshot, &group.latest, &prepared)
            }
            None => explain_event(snapshot, &group.latest, probe),
        };
        if let Some(id) = self.listener.explained(group, diagnosis) {
            if session.saved.len() >= 2 * MAX_GROUPS {
                // Los de los grupos que han salido de la tabla.
                let groups = &session.groups;
                session.saved.retain(|n, _| groups.by_number(*n).is_some());
            }
            session.saved.insert(number, id);
        }
        self.effort.worked(start, self.system.now());
    }

    /// WFP ya no responde. Se explica lo que se pueda con lo que se sabe: con la sesión siguiente no se podrá.
    fn explain_what_is_known(&mut self, session: &mut Session) {
        self.explain_identified(session, LAST_READ);
        while session.identifying.is_none()
            && self.effort.rest(self.system.now()).is_zero()
            && !self.system.wait_stop(Duration::ZERO)
            && let Some((number, group)) = session.waiting.pop()
        {
            if session.state.knows(&group) {
                self.identify(session, number, group);
                self.explain_identified(session, LAST_READ);
            } else {
                self.unexplained(1);
            }
        }
    }

    fn unexplained(&mut self, blocks: usize) {
        let blocks = u64::try_from(blocks).unwrap_or(u64::MAX);
        self.health.unexplained = self.health.unexplained.saturating_add(blocks);
    }

    /// Lo que tarde también es trabajo: escribir muchos bloqueos lo puede provocar cualquiera.
    fn tick(&mut self) {
        let start = self.system.now();
        self.listener.tick();
        self.effort.worked(start, self.system.now());
    }

    fn tell(&mut self) {
        if self.told.as_ref() != Some(&self.health) {
            self.listener.health(&self.health);
            self.told = Some(self.health.clone());
        }
    }
}

#[cfg(test)]
mod tests;
