//! El servicio atendiendo el pipe (`PLANS.md`, "Named pipe (fase 2)"): estado, historial, explicar un
//! programa, avisos y silenciar.
//!
//! - **Quién pregunta lo dice Windows** ([`Client`]), nunca el mensaje: cada usuario recibe solo lo de sus
//!   programas y lo del sistema, y sin las rutas de los de otro ([`privacy`]); el administrador, todo (D19).
//! - **Solo la interfaz cambia algo** (R30), y silenciar es para el usuario que lo pide.
//! - **La ruta que manda un cliente es texto**: ni se abre ni se comprueba si existe.
//! - **Con topes** ([`limits`]): peticiones por usuario, un trabajo caro a la vez y un plazo para él.
//! - **Cada conexión en su hilo**: un error o un cliente que no lee solo le afectan a él, y ninguno espera
//!   con el historial cogido, así que no frenan a quien vigila.
//!
//! El transporte está detrás de [`Client`] y el sistema de [`Sources`], para probarlo con falsos; los de
//! verdad están en `live.rs`.

mod hub;
mod limits;
mod live;
mod privacy;

use std::cell::Cell;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rewall_diag::{
    EventCollection, StateSource, StatusReport, app_id_key, explain_program, status_report,
};
use rewall_ipc::{
    BlockBrief, BlockEntry, BlockId, ChangeRequest, ExplainRequest, HistoryPage, IpcError, Notice,
    PageLimit, QueryRequest, Refusal, Request, Response, UnverifiedChange, server,
};
use rewall_model::{SystemProbe, WfpReason, WfpSnapshot};

pub use hub::Hub;
use hub::{Item, Queued};
use limits::{Budget, Slot, Timed};
pub use live::{Listening, LiveSources, listen};

use crate::desk::SharedDesk;
use crate::history::Viewer;
use crate::protected::Protected;

/// Lo que se le da a un mensaje para llegar o salir entero.
const MESSAGE_LIMIT: Duration = rewall_sys::pipe::MESSAGE_LIMIT;
/// Lo que puede tardar una explicación o un estado, contando la espera a su turno.
const WORK_LIMIT: Duration = Duration::from_secs(5);
/// Lo que vale una foto de WFP o un estado ya calculados: muchos preguntando no los repiten.
const FRESH: Duration = Duration::from_secs(5);
/// Cada cuánto mira una conexión suscrita si su cliente sigue ahí.
const IDLE: Duration = Duration::from_secs(1);

/// Una conexión: el pipe o, en los tests, una falsa.
pub trait Client {
    /// Para leer o escribir un mensaje.
    type Io<'a>: Read + Write
    where
        Self: 'a;

    /// Confirma quién es con la propia conexión; solo después del saludo. `false`: no se le atiende.
    fn authenticate(&mut self) -> bool;
    /// El SID de su usuario.
    fn user(&self) -> &str;
    /// Si tiene el grupo Administradores activado (D19).
    fn is_administrator(&self) -> bool;
    /// Si es la interfaz de ReWALL.
    fn is_ui(&self) -> bool;
    /// El siguiente mensaje tiene `limit` para llegar o salir entero.
    fn within(&mut self, limit: Duration) -> Self::Io<'_>;
    /// El cambio, si quien lo pide es la interfaz de ReWALL.
    fn authorize(&self, change: UnverifiedChange) -> Option<ChangeRequest>;
    fn is_open(&mut self) -> bool;
    /// Cierra dándole `limit` para leer lo último.
    fn finish(self, limit: Duration);
}

/// Lo que se le pregunta al sistema para contestar.
pub trait Sources: Send + Sync {
    /// Si no se tiene cogida `rewall-ui.exe` (ver `Installation`).
    fn ui_unheld(&self) -> bool {
        false
    }
    fn snapshot(&self) -> Result<WfpSnapshot, WfpReason>;
    fn events(&self) -> EventCollection;
    fn probe(&self) -> &dyn SystemProbe;
}

#[derive(Default)]
struct Cache {
    snapshot: Option<(Instant, Arc<WfpSnapshot>)>,
    status: Option<(Instant, StatusReport)>,
}

/// Lo que comparten todas las conexiones.
pub struct Server<S> {
    desk: Arc<Mutex<SharedDesk>>,
    hub: Arc<Hub>,
    sources: S,
    /// Las carpetas de los programas instalados para todos.
    installed: Protected,
    now: Box<dyn Fn() -> Instant + Send + Sync>,
    budget: Budget,
    work: Slot,
    cache: Mutex<Cache>,
    stopping: AtomicBool,
}

impl<S: Sources> Server<S> {
    pub fn new(
        desk: Arc<Mutex<SharedDesk>>,
        hub: Arc<Hub>,
        sources: S,
        installed: Protected,
        now: impl Fn() -> Instant + Send + Sync + 'static,
    ) -> Self {
        Self {
            desk,
            hub,
            sources,
            installed,
            now: Box::new(now),
            budget: Budget::default(),
            work: Slot::default(),
            cache: Mutex::default(),
            stopping: AtomicBool::new(false),
        }
    }

    /// Hace que terminen las conexiones que esperan avisos. Las que esperan a su cliente las corta el
    /// transporte.
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.hub.close();
    }

    fn is_stopping(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    fn desk(&self) -> MutexGuard<'_, SharedDesk> {
        self.desk.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Atiende una conexión hasta que se va, falla o se para. Nada de lo que haga su cliente sale de
    /// aquí.
    pub fn serve<C: Client>(&self, mut client: C) {
        let greeting = server::handshake(&mut client.within(MESSAGE_LIMIT));
        match greeting {
            Ok(()) => {}
            // Ya se le ha dicho nuestra versión: que le dé tiempo a leerla.
            Err(IpcError::VersionMismatch { .. }) => return client.finish(MESSAGE_LIMIT),
            Err(_) => return,
        }
        // Ya se ha leído algo de él: Windows deja mirar el token de su conexión.
        if !client.authenticate() {
            return;
        }
        while !self.is_stopping() {
            let Ok(Some(request)) = server::read_request(&mut client.within(MESSAGE_LIMIT)) else {
                return;
            };
            let allowed = self
                .budget
                .take(client.user(), cost(&request), (self.now)());
            let response = match request {
                _ if !allowed => Response::Refused(Refusal::Busy),
                Request::Query(QueryRequest::Subscribe) => return self.notify(client),
                Request::Query(query) => self.answer(&client, query),
                Request::Change(change) => self.change(&client, change),
            };
            if !send(&mut client, &response) {
                return;
            }
        }
    }

    fn answer<C: Client>(&self, client: &C, query: QueryRequest) -> Response {
        let admin = client.is_administrator();
        match query {
            QueryRequest::Status => self.status(client.user(), admin),
            QueryRequest::History { from, limit } => {
                Response::History(self.history(client.user(), admin, from, limit))
            }
            QueryRequest::Explain(request) => self.explain(&request, client.user(), admin),
            // La atiende `serve`: aquí no llega.
            QueryRequest::Subscribe => Response::Refused(Refusal::Failed),
        }
    }

    fn change<C: Client>(&self, client: &C, change: UnverifiedChange) -> Response {
        let Some(change) = client.authorize(change) else {
            return Response::Refused(Refusal::NotAllowed);
        };
        match self.desk().change(client.user(), change) {
            Ok(()) => Response::Done,
            Err(refusal) => Response::Refused(refusal),
        }
    }

    fn history(
        &self,
        user: &str,
        admin: bool,
        from: Option<BlockId>,
        limit: PageLimit,
    ) -> HistoryPage {
        let mut page = self.desk().page(&viewer(user, admin), user, from, limit);
        if !admin {
            let all = std::mem::take(&mut page.entries);
            let found = all.len();
            page.entries = all
                .into_iter()
                .filter_map(|entry| privacy::entry(entry, &self.installed))
                .collect();
            let hidden = u32::try_from(found - page.entries.len()).unwrap_or(u32::MAX);
            page.skipped = page.skipped.saturating_add(hidden);
        }
        page
    }

    /// La foto de WFP, de como mucho hace [`FRESH`].
    fn snapshot(&self) -> Result<Arc<WfpSnapshot>, WfpReason> {
        let now = (self.now)();
        if let Some((read, snapshot)) = &self.cache().snapshot
            && now.saturating_duration_since(*read) < FRESH
        {
            return Ok(Arc::clone(snapshot));
        }
        let snapshot = Arc::new(self.sources.snapshot()?);
        self.cache().snapshot = Some((now, Arc::clone(&snapshot)));
        Ok(snapshot)
    }

    fn status(&self, user: &str, admin: bool) -> Response {
        let deadline = (self.now)() + WORK_LIMIT;
        let Some(_turn) = self.work.acquire(user, WORK_LIMIT) else {
            return Response::Refused(Refusal::Busy);
        };
        let now = (self.now)();
        let cached = self
            .cache()
            .status
            .as_ref()
            .filter(|(made, _)| now.saturating_duration_since(*made) < FRESH)
            .map(|(_, report)| report.clone());
        let mut report = match cached {
            Some(report) => report,
            None => {
                let snapshot = match self.snapshot() {
                    Ok(snapshot) => snapshot,
                    Err(reason) => return Response::Refused(Refusal::Wfp { reason }),
                };
                let probe = self.timed(deadline, None);
                let mut report = status_report(&snapshot, &probe, StateSource::Live);
                report.events = Some(self.sources.events());
                // Uno a medias solo le vale a quien se quedó sin plazo (F-076b4a793b).
                if !probe.cut.get() {
                    self.cache().status = Some((now, report.clone()));
                }
                report
            }
        };
        report.history = Some(self.desk().status());
        // Fuera de la caché: cambia en cuanto se coge.
        report.ui_unheld = self.sources.ui_unheld();
        if !admin {
            let Some(redacted) = privacy::status(report, &self.installed) else {
                return Response::Refused(Refusal::Failed);
            };
            report = redacted;
        }
        Response::Status(Box::new(report))
    }

    fn explain(&self, request: &ExplainRequest, user: &str, admin: bool) -> Response {
        let deadline = (self.now)() + WORK_LIMIT;
        let Some(_turn) = self.work.acquire(user, WORK_LIMIT) else {
            return Response::Refused(Refusal::Busy);
        };
        let snapshot = match self.snapshot() {
            Ok(snapshot) => snapshot,
            Err(reason) => return Response::Refused(Refusal::Wfp { reason }),
        };
        let hidden = app_id_key(request.program.as_text());
        let probe = self.timed(deadline, Some(hidden));
        let mut diagnosis = explain_program(&snapshot, &request.to_query(), &probe);
        // Lo pone el cliente, con sus permisos.
        diagnosis.program.path = None;
        diagnosis.program.identity = None;
        if !admin {
            let Some(redacted) = privacy::diagnosis(diagnosis, &self.installed) else {
                return Response::Refused(Refusal::Failed);
            };
            diagnosis = redacted;
        }
        Response::Explanation(Box::new(diagnosis))
    }

    fn timed(&self, deadline: Instant, hidden: Option<String>) -> Timed<'_> {
        Timed {
            inner: self.sources.probe(),
            now: &*self.now,
            deadline,
            hidden,
            cut: Cell::new(false),
        }
    }

    /// Una conexión suscrita: desde aquí solo lleva avisos.
    fn notify<C: Client>(&self, mut client: C) {
        let user = client.user().to_owned();
        let admin = client.is_administrator();
        let seat = Seat {
            hub: &self.hub,
            id: self.hub.subscribe(&user, admin, client.is_ui()),
        };
        if send(&mut client, &Response::Subscribed) {
            while !self.is_stopping() && client.is_open() {
                let Some(queued) = self.hub.next(seat.id, IDLE) else {
                    continue;
                };
                if !self.deliver(&mut client, &user, admin, &queued) {
                    self.hub.give_back(seat.id, queued);
                    break;
                }
            }
        }
    }

    /// `false` si no se le puede escribir.
    fn deliver<C: Client>(&self, client: &mut C, user: &str, admin: bool, queued: &Queued) -> bool {
        let Some(mut notice) = self.notice(user, admin, &queued.item) else {
            return true;
        };
        loop {
            let sent = server::send_notice(&mut client.within(MESSAGE_LIMIT), &notice);
            match sent {
                Ok(()) => return true,
                // No ha salido nada: uno más corto.
                Err(IpcError::TooLarge { .. } | IpcError::OverLimit(_)) => match shorter(notice) {
                    Some(short) => notice = short,
                    None => return true,
                },
                Err(_) => return false,
            }
        }
    }

    /// El aviso, con lo que diga ahora el historial. `None` si ya no hay nada que decirle.
    fn notice(&self, user: &str, admin: bool, item: &Item) -> Option<Notice> {
        let viewer = viewer(user, admin);
        let entry = |id: BlockId| -> Option<BlockEntry> {
            let entry = self.desk().entry(&viewer, user, id)?;
            if admin {
                Some(entry)
            } else {
                privacy::entry(entry, &self.installed)
            }
        };
        match item {
            Item::Show(id) => entry(*id)
                .filter(|entry| !entry.muted)
                .map(|entry| Notice::Block(Box::new(entry))),
            Item::Update(id) => entry(*id)
                .filter(|entry| !entry.muted)
                .map(|entry| Notice::Update(Box::new(entry))),
            Item::Many { blocks, more } => {
                let mut named = Vec::new();
                let mut more = *more;
                for id in blocks {
                    match entry(*id) {
                        Some(entry) if entry.muted => {}
                        Some(entry) => named.push(BlockBrief {
                            id: *id,
                            program: entry.diagnosis.program,
                        }),
                        None => more = more.saturating_add(1),
                    }
                }
                (!named.is_empty() || more > 0).then_some(Notice::Many {
                    blocks: named,
                    more,
                })
            }
        }
    }
}

/// El sitio de una conexión suscrita, que se suelta aunque se salga por un pánico.
struct Seat<'a> {
    hub: &'a Hub,
    id: u64,
}

impl Drop for Seat<'_> {
    fn drop(&mut self) {
        self.hub.unsubscribe(self.id);
    }
}

fn viewer(user: &str, admin: bool) -> Viewer {
    if admin {
        Viewer::Administrator
    } else {
        Viewer::User(user.to_owned())
    }
}

/// Lo que gasta del tope de su usuario.
fn cost(request: &Request) -> u8 {
    match request {
        Request::Query(QueryRequest::Status | QueryRequest::Explain(_)) => 5,
        Request::Query(QueryRequest::History { .. } | QueryRequest::Subscribe) => 1,
        // Comprobar quién es abre archivos y mira su firma.
        Request::Change(_) => 2,
    }
}

/// `false` si hay que cerrar la conexión.
fn send<C: Client>(client: &mut C, response: &Response) -> bool {
    let sent = server::send_response(&mut client.within(MESSAGE_LIMIT), response);
    match sent {
        Ok(()) => true,
        Err(IpcError::TooLarge { .. } | IpcError::OverLimit(_)) => {
            let refused = Response::Refused(Refusal::TooLarge);
            server::send_response(&mut client.within(MESSAGE_LIMIT), &refused).is_ok()
        }
        Err(_) => false,
    }
}

/// Un resumen que nombra la mitad y cuenta el resto. Lo que no se puede acortar no sale.
fn shorter(notice: Notice) -> Option<Notice> {
    match notice {
        Notice::Many { mut blocks, more } if !blocks.is_empty() => {
            let keep = blocks.len() / 2;
            let cut = u64::try_from(blocks.len() - keep).unwrap_or(u64::MAX);
            blocks.truncate(keep);
            let more = more.saturating_add(cut);
            Some(Notice::Many { blocks, more })
        }
        Notice::Block(_) => Some(Notice::Many {
            blocks: Vec::new(),
            more: 1,
        }),
        Notice::Many { .. } | Notice::Update(_) => None,
    }
}

#[cfg(test)]
mod tests;
