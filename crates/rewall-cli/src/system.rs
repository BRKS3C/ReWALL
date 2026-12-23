//! Lo que la CLI pregunta al sistema, detrás de un *trait* ([`System`]) para poder testearla
//! con un PC falso. [`LiveSystem`] es el de verdad: `rewall-sys` (WFP, registro, archivos).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use std::time::Duration;

use rewall_ipc::{QueryRequest, Response, client};
use rewall_model::{EventCollectionStatus, Lang, NetEvent, SystemProbe, WfpReason, WfpSnapshot};
use rewall_service::setup::{self, Failure, Setup};
use rewall_sys::LiveProbe;
use rewall_sys::console::CtrlC;
use rewall_sys::pipe::{ConnectError, Endpoint, PipeClient};
use rewall_sys::wfp::{self, Engine};

pub use rewall_sys::wfp::{EventSource, Next};

/// Por qué falló una consulta a WFP: son datos, y se redacta en el idioma de quien lo lee.
pub type SystemError = WfpReason;

/// Por qué el servicio de ReWALL no ha contestado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// No está en marcha: se hace sin él, como siempre.
    NotRunning,
    /// Está, o alguien tiene su nombre, y no se ha podido hablar con él. El motivo, ya en el idioma del
    /// usuario.
    Failed(String),
}

/// Para conectar, y para que salga o llegue cada mensaje. La respuesta puede tardar: el servicio hace
/// los trabajos caros de uno en uno.
const CONNECT_LIMIT: Duration = Duration::from_secs(3);
const ANSWER_LIMIT: Duration = Duration::from_secs(20);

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
    /// Pregunta al servicio de ReWALL. Solo consultas: la CLI no puede cambiar nada, que para eso está
    /// la interfaz (R30).
    fn ask_service(&self, _query: &QueryRequest) -> Result<Response, ServiceError> {
        Err(ServiceError::NotRunning)
    }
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
    /// El nombre del servicio al que se le pregunta.
    service: String,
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
            service: "ReWALL".to_owned(),
        }
    }

    /// Pregunta a otro servicio: el de prueba de los tests de administrador. `rewall` no lo ofrece.
    pub fn asking(mut self, service: &str) -> Self {
        service.clone_into(&mut self.service);
        self
    }
}

impl Default for LiveSystem {
    fn default() -> Self {
        Self::new()
    }
}

impl System for LiveSystem {
    fn lang(&self) -> Lang {
        self.lang
    }

    fn ask_service(&self, query: &QueryRequest) -> Result<Response, ServiceError> {
        let lang = self.lang;
        // Una conexión por pregunta: el servicio suelta las que callan.
        let endpoint = Endpoint::of_service(&self.service);
        let mut pipe =
            PipeClient::connect(&endpoint, CONNECT_LIMIT).map_err(|error| match error {
                ConnectError::NotRunning => ServiceError::NotRunning,
                other => ServiceError::Failed(other.text(lang)),
            })?;
        let failed = |error: rewall_ipc::IpcError| ServiceError::Failed(error.text(lang));
        client::handshake(&mut pipe.within(ANSWER_LIMIT)).map_err(failed)?;
        client::send_query(&mut pipe.within(ANSWER_LIMIT), query).map_err(failed)?;
        client::read_response(&mut pipe.within(ANSWER_LIMIT)).map_err(failed)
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
        Ok(Box::new(wfp::subscribe()?))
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
