//! El pipe y el sistema de verdad.

use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rewall_diag::EventCollection;
use rewall_ipc::{ChangeRequest, UnverifiedChange};
use rewall_model::{SystemProbe, WfpReason, WfpSnapshot};
use rewall_sys::LiveProbe;
use rewall_sys::pipe::{Connection, Endpoint, Installation, PipeIo, PipeServer, Stopper, UiHold};
use rewall_sys::wfp::Engine;

use super::{Client, Server, Sources};

/// Cada cuánto se vuelve a intentar crear el pipe si otro tiene su nombre o falla.
const RETRY: Duration = Duration::from_secs(10);

/// WFP y el sistema de este PC.
pub struct LiveSources {
    /// `None` si no se sabe dónde está instalado ReWALL.
    ui: Option<UiHold>,
}

impl LiveSources {
    pub fn new(installation: Option<&Installation>) -> Self {
        Self {
            ui: installation.map(Installation::ui_hold),
        }
    }
}

impl Sources for LiveSources {
    fn ui_unheld(&self) -> bool {
        self.ui.as_ref().is_some_and(|ui| !ui.is_held())
    }

    fn snapshot(&self) -> Result<WfpSnapshot, WfpReason> {
        Ok(Engine::open()?.snapshot()?)
    }

    fn events(&self) -> EventCollection {
        let status = Engine::open().and_then(|engine| engine.event_collection_status());
        match status {
            Ok(status) => EventCollection::of(&status),
            Err(error) => EventCollection::Unknown {
                reason: error.into(),
            },
        }
    }

    fn probe(&self) -> &dyn SystemProbe {
        &LiveProbe
    }
}

/// Una conexión del pipe.
struct Piped<'a> {
    connection: Connection,
    /// `None` si no se sabe dónde está instalado ReWALL: entonces nadie es la interfaz.
    installation: Option<&'a Installation>,
}

impl Client for Piped<'_> {
    type Io<'b>
        = PipeIo<'b>
    where
        Self: 'b;

    fn authenticate(&mut self) -> bool {
        self.connection.authenticate().is_ok()
    }

    fn user(&self) -> &str {
        self.connection.peer().user_sid()
    }

    fn is_administrator(&self) -> bool {
        self.connection.peer().is_administrator()
    }

    fn is_ui(&self) -> bool {
        self.installation
            .is_some_and(|installation| self.connection.peer().verify_ui(installation).is_ok())
    }

    fn within(&mut self, limit: Duration) -> PipeIo<'_> {
        self.connection.within(limit)
    }

    fn authorize(&self, change: UnverifiedChange) -> Option<ChangeRequest> {
        // Se comprueba en cada cambio: la sesión puede haber dejado de ser la activa.
        let ui = self.connection.peer().verify_ui(self.installation?).ok()?;
        Some(change.authorize(&ui))
    }

    fn is_open(&mut self) -> bool {
        self.connection.is_open()
    }

    fn finish(self, limit: Duration) {
        self.connection.finish(limit);
    }
}

#[derive(Default)]
struct Stop {
    asked: bool,
    pipe: Option<Stopper>,
}

#[derive(Default)]
struct Shared {
    stop: Mutex<Stop>,
    asked: Condvar,
}

impl Shared {
    /// `true` si hay que parar. Espera como mucho `limit`.
    fn wait(&self, limit: Duration) -> bool {
        let stop = self.stop.lock().unwrap_or_else(PoisonError::into_inner);
        let (stop, _) = self
            .asked
            .wait_timeout_while(stop, limit, |stop| !stop.asked)
            .unwrap_or_else(PoisonError::into_inner);
        stop.asked
    }
}

/// El pipe, atendiéndose en sus propios hilos.
pub struct Listening<S: Sources + 'static> {
    server: Arc<Server<S>>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl<S: Sources + 'static> Listening<S> {
    /// Corta las conexiones y espera a que terminen.
    pub fn stop(mut self) {
        self.server.stop();
        {
            let mut stop = self
                .shared
                .stop
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            stop.asked = true;
            if let Some(pipe) = &stop.pipe {
                pipe.stop();
            }
        }
        self.shared.asked.notify_all();
        if let Some(thread) = self.thread.take() {
            // Un pánico en él ya no importa: se está parando.
            let _ = thread.join();
        }
    }
}

/// Atiende el pipe de `endpoint` hasta [`Listening::stop`]. Si no se puede crear (otro tiene su nombre,
/// por ejemplo), se vuelve a intentar.
pub fn listen<S: Sources + 'static>(
    server: Arc<Server<S>>,
    endpoint: Endpoint,
    installation: Option<Installation>,
) -> std::io::Result<Listening<S>> {
    let shared = Arc::new(Shared::default());
    let (serving, state) = (Arc::clone(&server), Arc::clone(&shared));
    let thread = thread::Builder::new()
        .name("pipe".to_owned())
        .spawn(move || {
            while !state.wait(Duration::ZERO) {
                if let Ok(mut pipe) = PipeServer::new(&endpoint) {
                    {
                        let mut stop = state.stop.lock().unwrap_or_else(PoisonError::into_inner);
                        if stop.asked {
                            return;
                        }
                        stop.pipe = Some(pipe.stopper());
                    }
                    accept(&serving, &state, &mut pipe, installation.as_ref());
                }
                if state.wait(RETRY) {
                    return;
                }
            }
        })?;
    Ok(Listening {
        server,
        shared,
        thread: Some(thread),
    })
}

/// Cada conexión, en su hilo. Vuelve cuando se para o si el pipe falla una y otra vez.
fn accept<S: Sources>(
    server: &Server<S>,
    state: &Shared,
    pipe: &mut PipeServer,
    installation: Option<&Installation>,
) {
    thread::scope(|scope| {
        let mut failures = 0;
        while failures < 8 {
            match pipe.accept() {
                Ok(Some(connection)) => {
                    failures = 0;
                    let client = Piped {
                        connection,
                        installation,
                    };
                    // Si no se puede crear el hilo, se suelta la conexión. Y un pánico al atenderla se
                    // queda en ella: solo su cliente se queda sin respuesta.
                    let _ = thread::Builder::new().spawn_scoped(scope, move || {
                        let serve = std::panic::AssertUnwindSafe(|| server.serve(client));
                        let _ = std::panic::catch_unwind(serve);
                    });
                }
                Ok(None) => return,
                Err(_) => {
                    failures += 1;
                    if state.wait(Duration::from_secs(1)) {
                        return;
                    }
                }
            }
        }
    });
}
