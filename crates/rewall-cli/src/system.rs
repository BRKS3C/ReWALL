//! Lo que la CLI pregunta al sistema, detrás de un *trait* ([`System`]) para poder testearla
//! con un PC falso. [`LiveSystem`] es el de verdad: `rewall-sys` (WFP, registro, archivos).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use rewall_model::{EventCollectionStatus, Lang, NetEvent, SystemProbe, WfpReason, WfpSnapshot};
use rewall_service::setup::{self, Failure, Setup};
use rewall_sys::LiveProbe;
use rewall_sys::console::CtrlC;
use rewall_sys::wfp::{self, Engine, NetEventSubscription};

/// Por qué falló una consulta a WFP: son datos, y se redacta en el idioma de quien lo lee.
pub type SystemError = WfpReason;

/// Lo que da una suscripción a los eventos de WFP al esperar uno.
#[derive(Debug)]
pub enum Next {
    Event(Box<NetEvent>),
    /// No llegó nada en ese tiempo.
    Timeout,
    /// La suscripción se cerró.
    Closed,
}

/// Una suscripción a los eventos de WFP. Soltarla la cancela.
pub trait EventSource {
    /// Espera un evento como mucho `timeout`.
    fn next(&mut self, timeout: Duration) -> Next;
    /// Eventos que no cupieron en la cola y se perdieron.
    fn lost(&self) -> u64;
}

/// El sistema, para la CLI.
pub trait System {
    /// El idioma de los textos (R42).
    fn lang(&self) -> Lang;
    /// Las consultas que hace el diagnóstico (dueños, rutas e identidad de los programas).
    fn probe(&self) -> &dyn SystemProbe;
    /// `true` si el proceso tiene permisos de administrador.
    fn is_elevated(&self) -> bool;
    /// Una variable de entorno (`PATH`).
    fn env_var(&self, name: &str) -> Option<OsString>;
    /// La carpeta actual, para las rutas relativas.
    fn current_dir(&self) -> Option<PathBuf>;
    /// Las rutas de "App Paths" de un ejecutable (`chrome.exe`).
    fn app_paths(&self, exe_name: &str) -> Vec<PathBuf>;
    /// La ruta NT de WFP de un archivo que existe (`\device\harddiskvolume2\…`).
    fn dos_to_nt_path(&self, path: &Path) -> Option<String>;
    /// El estado de WFP de este PC.
    fn snapshot(&self) -> Result<WfpSnapshot, SystemError>;
    /// Si WFP registra los descartes.
    fn event_collection(&self) -> Result<EventCollectionStatus, SystemError>;
    /// Los eventos del registro de WFP.
    fn net_events(&self) -> Result<Vec<NetEvent>, SystemError>;
    /// Se suscribe a los eventos de WFP.
    fn subscribe(&self) -> Result<Box<dyn EventSource>, SystemError>;
    /// Instala ReWALL en este PC y arranca su servicio. Devuelve su carpeta.
    fn install_service(&self) -> Result<PathBuf, Failure>;
    /// Quita ReWALL de este PC. Devuelve la carpeta que tenía, o `None` si no estaba instalado.
    fn uninstall_service(&self) -> Result<Option<PathBuf>, Failure>;
    /// Empieza a vigilar Ctrl+C para que no termine el proceso. `false` si no se puede (Ctrl+C
    /// lo terminará, como siempre).
    fn watch_interrupt(&self) -> bool;
    /// `true` si se pulsó Ctrl+C desde [`System::watch_interrupt`].
    fn interrupted(&self) -> bool;
}

/// El sistema de verdad.
#[derive(Debug)]
pub struct LiveSystem {
    lang: Lang,
    ctrl_c: OnceLock<Option<CtrlC>>,
}

impl LiveSystem {
    /// En el idioma de Windows del usuario ([`rewall_sys::ui_lang`]).
    pub fn new() -> Self {
        Self::with_lang(rewall_sys::ui_lang())
    }

    /// En un idioma fijo: para probarlo sin depender del de este PC (R41).
    pub fn with_lang(lang: Lang) -> Self {
        Self {
            lang,
            ctrl_c: OnceLock::new(),
        }
    }
}

impl Default for LiveSystem {
    fn default() -> Self {
        Self::new()
    }
}

/// La suscripción de verdad: cancelarla es soltarla.
struct LiveEvents(NetEventSubscription);

impl EventSource for LiveEvents {
    fn next(&mut self, timeout: Duration) -> Next {
        match self.0.recv_timeout(timeout) {
            Ok(event) => Next::Event(Box::new(event)),
            Err(RecvTimeoutError::Timeout) => Next::Timeout,
            Err(RecvTimeoutError::Disconnected) => Next::Closed,
        }
    }

    fn lost(&self) -> u64 {
        self.0.lost()
    }
}

impl System for LiveSystem {
    fn lang(&self) -> Lang {
        self.lang
    }

    fn probe(&self) -> &dyn SystemProbe {
        &LiveProbe
    }

    fn is_elevated(&self) -> bool {
        wfp::is_elevated()
    }

    fn env_var(&self, name: &str) -> Option<OsString> {
        std::env::var_os(name)
    }

    fn current_dir(&self) -> Option<PathBuf> {
        std::env::current_dir().ok()
    }

    fn app_paths(&self, exe_name: &str) -> Vec<PathBuf> {
        LiveProbe.app_paths(exe_name)
    }

    fn dos_to_nt_path(&self, path: &Path) -> Option<String> {
        LiveProbe.dos_to_nt_path(path).ok()
    }

    fn snapshot(&self) -> Result<WfpSnapshot, SystemError> {
        Ok(wfp::snapshot()?)
    }

    fn event_collection(&self) -> Result<EventCollectionStatus, SystemError> {
        Ok(Engine::open()?.event_collection_status()?)
    }

    fn net_events(&self) -> Result<Vec<NetEvent>, SystemError> {
        Ok(Engine::open()?.net_events()?)
    }

    fn subscribe(&self) -> Result<Box<dyn EventSource>, SystemError> {
        Ok(Box::new(LiveEvents(wfp::subscribe()?)))
    }

    fn install_service(&self) -> Result<PathBuf, Failure> {
        let setup = Setup::of_this_pc()?;
        setup::install(&setup, self.lang)?;
        Ok(setup.folder().to_owned())
    }

    fn uninstall_service(&self) -> Result<Option<PathBuf>, Failure> {
        let setup = Setup::of_this_pc()?;
        let found = setup::uninstall(&setup)?;
        Ok(found.then(|| setup.folder().to_owned()))
    }

    fn watch_interrupt(&self) -> bool {
        self.ctrl_c.get_or_init(CtrlC::watch).is_some()
    }

    fn interrupted(&self) -> bool {
        self.ctrl_c
            .get()
            .and_then(Option::as_ref)
            .is_some_and(CtrlC::is_set)
    }
}
