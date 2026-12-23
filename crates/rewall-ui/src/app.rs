//! La bandeja: une la conexión con el servicio y el icono.

use std::cell::Cell;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rewall_model::Lang;
use rewall_sys::pipe::Endpoint;
use rewall_sys::ui::{self, App, Flow, SingleInstance, View, Waker};
use rewall_ui::link::{self, Timer};
use rewall_ui::live::Pipe;
use rewall_ui::state::{Down, State, Status, Update};
use rewall_ui::view::{self, EXIT};

/// Lo que se ve y con qué despertar a la bandeja cuando cambia.
#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    waker: Mutex<Option<Waker>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn apply(&self, update: Update) {
        let changed = lock(&self.state).apply(update);
        if changed && let Some(waker) = *lock(&self.waker) {
            waker.wake();
        }
    }
}

struct Tray {
    shared: Arc<Shared>,
    lang: Lang,
    /// Los bloqueos nuevos que enseñaba el menú al abrirse.
    shown: Cell<u64>,
}

impl App for Tray {
    fn view(&self) -> View {
        view::view(lock(&self.shared.state).status(), self.lang)
    }

    fn menu_opened(&self) {
        let status = lock(&self.shared.state).status();
        self.shown.set(match status {
            Status::Working { new_blocks } => new_blocks,
            Status::Connecting | Status::Down(_) => 0,
        });
    }

    fn menu_closed(&self) {
        self.shared.apply(Update::Seen(self.shown.replace(0)));
    }

    fn choose(&self, id: u32) -> Flow {
        if id == EXIT {
            Flow::Exit
        } else {
            Flow::Continue
        }
    }
}

/// El reloj de verdad. Los hilos se acaban con el proceso: nadie les pide que paren.
struct Clock;

impl Timer for Clock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wait(&self, limit: Duration) -> bool {
        thread::sleep(limit);
        false
    }
}

/// Si el hilo que sigue al servicio se acaba (un pánico), que no siga pareciendo que todo va bien.
struct Watched(Arc<Shared>);

impl Drop for Watched {
    fn drop(&mut self) {
        self.0.apply(Update::Lost(Down::Unresponsive));
    }
}

fn follow(shared: Arc<Shared>) {
    let guard = Watched(shared);
    let service = Pipe::new(Endpoint::rewall());
    link::follow(&service, &Clock, &mut |update| guard.0.apply(update));
}

fn check(shared: &Shared) {
    let service = Pipe::new(Endpoint::rewall());
    link::check(&service, &Clock, &mut |update| shared.apply(update));
}

pub(crate) fn run() -> ExitCode {
    let Some(_instance) = SingleInstance::acquire("ReWALL-UI") else {
        return ExitCode::SUCCESS;
    };
    let shared = Arc::new(Shared::default());
    let tray = Tray {
        shared: Arc::clone(&shared),
        lang: rewall_sys::ui_lang(),
        shown: Cell::new(0),
    };
    let started = move |waker: Waker| {
        *lock(&shared.waker) = Some(waker);
        let checked = Arc::clone(&shared);
        let followed = thread::Builder::new().name("servicio".to_owned()).spawn({
            let shared = Arc::clone(&shared);
            move || follow(shared)
        });
        let pinged = thread::Builder::new()
            .name("comprobar".to_owned())
            .spawn(move || check(&checked));
        // Sin ellos no se sabe nada del servicio.
        if followed.is_err() || pinged.is_err() {
            shared.apply(Update::Lost(Down::Unresponsive));
        }
    };
    match ui::run(Box::new(tray), started) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}
