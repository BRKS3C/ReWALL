//! La bandeja: une la conexión con el servicio, el icono y los avisos.

use std::cell::{Cell, RefCell};
use std::process::{Command, ExitCode};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use rewall_ipc::{BlockId, Notice};
use rewall_model::Lang;
use rewall_model::identity::{TOAST_ACTIVATOR, TOAST_AUMID};
use rewall_sys::pipe::Endpoint;
use rewall_sys::ui::{
    self, App, Flow, SingleInstance, ToastActivator, Toasts, View, Waker, allow_foreground,
    allow_service_to_identify, has_medium_integrity, init_notification_thread, own_image,
    release_memory,
};
use rewall_ui::args;
use rewall_ui::link::{self, Timer};
use rewall_ui::live::Pipe;
use rewall_ui::state::{Down, State, Status, Update};
use rewall_ui::toast::{self, Activation, Message};
use rewall_ui::view::{self, EXIT, OPEN};

/// Lo que se ve y con qué despertar a la bandeja cuando cambia.
#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    waker: Mutex<Option<Waker>>,
    /// Se ha enseñado un aviso o el menú desde la última vez que se devolvió la memoria.
    used: AtomicBool,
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
    toasts: Toasts,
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

    fn activate(&self) {
        let status = lock(&self.shared.state).status();
        if let Status::Working { new_blocks } = status {
            self.shared.apply(Update::Seen(new_blocks));
        }
        open_window(None);
    }

    fn menu_closed(&self) {
        self.shared.used.store(true, Ordering::Relaxed);
        self.shared.apply(Update::Seen(self.shown.replace(0)));
    }

    fn uninstalling(&self) {
        // Si falla, quedan en el centro de notificaciones hasta que Windows los caduque.
        let _ = self.toasts.clear();
    }

    fn choose(&self, id: u32) -> Flow {
        match id {
            EXIT => return Flow::Exit,
            OPEN => open_window(None),
            _ => {}
        }
        Flow::Continue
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

fn follow(shared: Arc<Shared>, toasts: Toasts, lang: Lang) {
    let guard = Watched(Arc::clone(&shared));
    let service = Pipe::new(Endpoint::rewall());
    init_notification_thread();
    link::follow(
        &service,
        &Clock,
        &mut |update| guard.0.apply(update),
        &mut |notice| {
            notify(&toasts, notice, lang);
            shared.used.store(true, Ordering::Relaxed);
        },
    );
}

/// Enseña un aviso o pone al día el que ya había. Si Windows no deja, el bloqueo sigue en la bandeja y en
/// el historial.
fn notify(toasts: &Toasts, notice: &Notice, lang: Lang) {
    let _ = match toast::from_notice(notice, lang) {
        Some(Message::Show(toast)) => toasts.show(&toast),
        Some(Message::Update { tag, foot }) => toasts.update(&tag, &foot),
        None => Ok(()),
    };
}

/// Atiende lo que se pulsa en los avisos, fuera del hilo de la interfaz.
fn act(clicks: Receiver<Activation>, toasts: Toasts, lang: Lang) {
    let service = Pipe::new(Endpoint::rewall());
    init_notification_thread();
    for click in clicks {
        match click {
            Activation::Mute(id) => {
                if service.mute(id).is_err() {
                    let _ = toasts.show(&toast::mute_failed(lang));
                }
            }
            Activation::Open(id) => open_window(Some(id)),
            Activation::Show => open_window(None),
        }
    }
}

/// Abre la ventana en otro proceso de este programa, que termina al cerrarla. Si ya hay una, la nueva le pide
/// que enseñe ese bloqueo.
fn open_window(block: Option<BlockId>) {
    // El archivo que está en marcha, no el camino por el que se lanzó (D26): un enlace se puede cambiar.
    let Ok(program) = own_image() else {
        return;
    };
    let id = block.map(|id| id.0.to_string());
    // Si no se puede, el bloqueo sigue en el historial.
    if let Ok(window) = Command::new(program).arg(args::WINDOW).args(id).spawn() {
        // Para que se ponga delante de lo que el usuario tenga abierto.
        allow_foreground(window.id());
    }
}

/// Desde ahora llegan los clics de los avisos: también el que ha hecho que Windows arranque la interfaz.
/// Si no se puede, los avisos se ven igual y sus botones no hacen nada.
fn listen_to_clicks(lang: Lang) -> Option<ToastActivator> {
    let (click, clicks) = toast::click_queue();
    let toasts = Toasts::new(TOAST_AUMID);
    thread::Builder::new()
        .name("toasts".to_owned())
        .spawn(move || act(clicks, toasts, lang))
        .ok()?;
    ToastActivator::register(TOAST_ACTIVATOR, click).ok()
}

fn check(shared: &Shared) {
    let service = Pipe::new(Endpoint::rewall());
    link::check(&service, &Clock, &mut |update| {
        shared.apply(update);
        // Con la comprobación, cada medio minuto: nunca mientras se está usando.
        if shared.used.swap(false, Ordering::Relaxed) {
            release_memory();
        }
    });
}

pub(crate) fn run() -> ExitCode {
    // Antes de coger la instancia única: un proceso aislado no puede quedársela.
    if !has_medium_integrity() {
        return ExitCode::FAILURE;
    }
    let Some(_instance) = SingleInstance::acquire("ReWALL-UI") else {
        return ExitCode::SUCCESS;
    };
    // Antes de hablar con el servicio. Si falla, la interfaz arrancada para un clic no podrá hacerlo, y la
    // bandeja lo dirá.
    let _ = allow_service_to_identify();
    let shared = Arc::new(Shared::default());
    let lang = rewall_sys::ui_lang();
    let toasts = Toasts::new(TOAST_AUMID);
    let tray = Tray {
        toasts: toasts.clone(),
        shared: Arc::clone(&shared),
        lang,
        shown: Cell::new(0),
    };
    // Vive mientras la bandeja: al soltarlo se deja de atender clics.
    let activator = Rc::new(RefCell::new(None));
    let registered = Rc::clone(&activator);
    let started = move |waker: Waker| {
        *lock(&shared.waker) = Some(waker);
        // En este hilo, que es el que atiende los mensajes.
        *registered.borrow_mut() = listen_to_clicks(lang);
        let checked = Arc::clone(&shared);
        let followed = thread::Builder::new().name("service".to_owned()).spawn({
            let shared = Arc::clone(&shared);
            move || follow(shared, toasts, lang)
        });
        let pinged = thread::Builder::new()
            .name("health".to_owned())
            .spawn(move || check(&checked));
        // Sin ellos no se sabe nada del servicio.
        if followed.is_err() || pinged.is_err() {
            shared.apply(Update::Lost(Down::Unresponsive));
        }
    };
    let code = match ui::run(Box::new(tray), started) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    };
    drop(activator);
    code
}
