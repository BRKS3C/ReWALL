//! Ser un servicio de Windows: el proceso que arranca el administrador de servicios.
//!
//! Windows llama a [`service_main`] en un hilo suyo y le manda las órdenes a [`on_control`] en otro.
//! Ninguna de las dos funciones puede llevar datos propios, así que lo que comparten está en
//! [`SHARED`]: hay un solo servicio por proceso (`SERVICE_WIN32_OWN_PROCESS`).

use std::ffi::c_void;
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use windows::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows::core::{PCWSTR, PWSTR};

use super::error::ServiceError;

/// Lo que hace el servicio. Avisa con [`Host::ready`] cuando ya funciona y vuelve cuando
/// [`Host::wait_stop`] dice que hay que parar.
///
/// Un error es un código propio, que queda en el registro de eventos de Windows; Windows lo trata como
/// un fallo y vuelve a arrancar el servicio (`NewService::restart_after`).
pub type Body = fn(&Host) -> Result<(), u32>;

/// Lo que se le dice a Windows que puede tardar en arrancar o en parar, en milisegundos.
const PENDING_HINT: u32 = 10_000;

/// Por dónde va. Solo avanza: Windows no admite que se vuelva atrás.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Phase {
    NotStarted,
    Starting,
    Running,
    Stopping,
    Stopped,
}

/// Con lo que se le dice a Windows en qué estado está el servicio.
struct StatusHandle(SERVICE_STATUS_HANDLE);

// SAFETY: es un identificador que da Windows, no memoria de este proceso; vale en cualquier hilo y no
// se cierra (documentación de `RegisterServiceCtrlHandlerExW`).
unsafe impl Send for StatusHandle {}

struct Progress {
    handle: Option<StatusHandle>,
    phase: Phase,
}

struct Shared {
    progress: Mutex<Progress>,
    changed: Condvar,
}

static SHARED: Shared = Shared {
    progress: Mutex::new(Progress {
        handle: None,
        phase: Phase::NotStarted,
    }),
    changed: Condvar::new(),
};

static BODY: OnceLock<Body> = OnceLock::new();

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Progress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Pasa a `phase` y se lo dice a Windows, salvo que ya fuera por ahí o más adelante.
    fn advance(&self, phase: Phase, failure: Option<u32>) {
        let mut progress = self.lock();
        if phase <= progress.phase {
            return;
        }
        progress.phase = phase;
        if let Some(handle) = &progress.handle {
            // SAFETY: el handle lo dio `RegisterServiceCtrlHandlerExW` a este proceso, y la estructura
            // vive durante la llamada. Con el cerrojo echado, nada sigue a SERVICE_STOPPED.
            // Si falla no hay a quién decírselo: Windows dará el servicio por colgado.
            let _ = unsafe { SetServiceStatus(handle.0, &status(phase, failure)) };
        }
        self.changed.notify_all();
    }
}

fn status(phase: Phase, failure: Option<u32>) -> SERVICE_STATUS {
    let (state, accepted) = match phase {
        Phase::NotStarted | Phase::Starting => (SERVICE_START_PENDING, 0),
        Phase::Running => (
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        ),
        Phase::Stopping => (SERVICE_STOP_PENDING, 0),
        Phase::Stopped => (SERVICE_STOPPED, 0),
    };
    let pending = matches!(phase, Phase::Starting | Phase::Stopping);
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: failure.map_or(NO_ERROR.0, |_| ERROR_SERVICE_SPECIFIC_ERROR.0),
        dwServiceSpecificExitCode: failure.unwrap_or(0),
        dwCheckPoint: u32::from(pending),
        dwWaitHint: if pending { PENDING_HINT } else { 0 },
    }
}

/// El servicio, visto desde lo que hace ([`Body`]).
#[derive(Debug)]
pub struct Host {
    name: String,
}

impl Host {
    /// El nombre con el que está instalado.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Ya funciona. Hasta entonces, para Windows está arrancando y no se puede parar.
    pub fn ready(&self) {
        SHARED.advance(Phase::Running, None);
    }

    /// Espera como mucho `limit` a que Windows pida parar, también porque se apaga el PC. `true` si ya
    /// lo ha pedido. Con `Duration::MAX`, espera lo que haga falta.
    pub fn wait_stop(&self, limit: Duration) -> bool {
        let asked = |progress: &Progress| progress.phase >= Phase::Stopping;
        let (progress, _) = SHARED
            .changed
            .wait_timeout_while(SHARED.lock(), limit, |progress| !asked(progress))
            .unwrap_or_else(PoisonError::into_inner);
        asked(&progress)
    }
}

/// Convierte este proceso en el servicio y ejecuta `body`; vuelve cuando se ha parado. Solo una vez por
/// proceso, y solo si lo ha arrancado Windows: si no, [`ServiceError::NotStartedByWindows`].
pub fn run(body: Body) -> Result<(), ServiceError> {
    BODY.get_or_init(|| body);
    // Con SERVICE_WIN32_OWN_PROCESS, Windows no mira el nombre.
    let mut name = [0u16];
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: la tabla termina en una entrada vacía, como pide Windows, y ella y el nombre viven durante
    // la llamada, que no vuelve hasta que el servicio se para. `service_main` tiene la firma que se pide.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }?;
    Ok(())
}

/// Lo llama Windows en un hilo nuevo. Un pánico aquí aborta el proceso (no puede salir de una función
/// `extern`), y Windows lo trata como una caída: vuelve a arrancar el servicio.
unsafe extern "system" fn service_main(count: u32, arguments: *mut PWSTR) {
    let name = [0u16];
    // SAFETY: el nombre termina en cero y vive durante la llamada; `on_control` tiene la firma que se pide
    // y vive todo el proceso. No recibe ningún puntero nuestro.
    let registered =
        unsafe { RegisterServiceCtrlHandlerExW(PCWSTR(name.as_ptr()), Some(on_control), None) };
    let Ok(handle) = registered else {
        // Sin él no se le puede decir nada a Windows, que esperaría sin fin.
        std::process::exit(1);
    };
    SHARED.lock().handle = Some(StatusHandle(handle));
    SHARED.advance(Phase::Starting, None);
    // SAFETY: son los argumentos que da Windows, sin tocar.
    let host = Host {
        name: unsafe { own_name(count, arguments) },
    };
    let result = BODY.get().map_or(Ok(()), |body| body(&host));
    SHARED.advance(Phase::Stopped, result.err());
}

/// El nombre del servicio: Windows lo da siempre como primer argumento.
///
/// # Safety
/// `arguments` es nulo o apunta a `count` textos terminados en cero, como los que recibe [`service_main`].
unsafe fn own_name(count: u32, arguments: *const PWSTR) -> String {
    if count == 0 || arguments.is_null() {
        return String::new();
    }
    // SAFETY: hay al menos uno, y es nulo o termina en cero: lo garantiza quien llama.
    unsafe {
        let name = arguments.read();
        if name.is_null() {
            String::new()
        } else {
            String::from_utf16_lossy(name.as_wide())
        }
    }
}

/// Las órdenes de Windows. Solo avisa: quien para es el servicio.
unsafe extern "system" fn on_control(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            SHARED.advance(Phase::Stopping, None);
            NO_ERROR.0
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR.0,
        _ => ERROR_CALL_NOT_IMPLEMENTED.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> Host {
        Host {
            name: "ReWALL".to_owned(),
        }
    }

    #[test]
    fn a_mano_no_es_un_servicio() {
        assert_eq!(run(|_| Ok(())), Err(ServiceError::NotStartedByWindows));
    }

    #[test]
    fn solo_se_puede_parar_en_marcha_y_un_fallo_se_dice() {
        let running = status(Phase::Running, None);
        assert_eq!(
            running.dwControlsAccepted & SERVICE_ACCEPT_STOP,
            SERVICE_ACCEPT_STOP
        );
        for phase in [Phase::Starting, Phase::Stopping, Phase::Stopped] {
            assert_eq!(status(phase, None).dwControlsAccepted, 0, "{phase:?}");
        }
        assert_eq!(status(Phase::Stopped, None).dwWin32ExitCode, 0);
        let failed = status(Phase::Stopped, Some(7));
        assert_eq!(failed.dwWin32ExitCode, ERROR_SERVICE_SPECIFIC_ERROR.0);
        assert_eq!(failed.dwServiceSpecificExitCode, 7);
    }

    #[test]
    fn su_nombre_es_el_primer_argumento_que_da_windows() {
        let mut texts = ["ReWALL ñ\0", "otro\0"].map(|t| t.encode_utf16().collect::<Vec<u16>>());
        let arguments = texts.each_mut().map(|text| PWSTR(text.as_mut_ptr()));
        // SAFETY: dos textos vivos terminados en cero.
        assert_eq!(unsafe { own_name(2, arguments.as_ptr()) }, "ReWALL ñ");
        let nothing = [PWSTR::null()];
        for (count, arguments) in [
            (0, arguments.as_ptr()),
            (1, std::ptr::null()),
            (1, nothing.as_ptr()),
        ] {
            // SAFETY: nulo, sin textos o con uno nulo.
            assert_eq!(unsafe { own_name(count, arguments) }, "");
        }
    }

    /// Una parada que llega tarde no resucita un servicio ya parado.
    #[test]
    fn la_parada_avisa_a_quien_espera_y_no_se_vuelve_atras() {
        let host = host();
        SHARED.advance(Phase::Running, None);
        assert!(!host.wait_stop(Duration::from_millis(10)));
        // SAFETY: se le llama como Windows, sin datos.
        let ask =
            |control| unsafe { on_control(control, 0, std::ptr::null_mut(), std::ptr::null_mut()) };
        assert_eq!(ask(SERVICE_CONTROL_INTERROGATE), NO_ERROR.0);
        assert_eq!(ask(200), ERROR_CALL_NOT_IMPLEMENTED.0);
        assert!(!host.wait_stop(Duration::ZERO));
        let waiting = std::thread::spawn(|| self::host().wait_stop(Duration::MAX));
        assert_eq!(ask(SERVICE_CONTROL_STOP), NO_ERROR.0);
        assert!(waiting.join().unwrap());
        SHARED.advance(Phase::Stopped, None);
        ask(SERVICE_CONTROL_STOP);
        host.ready();
        assert_eq!(SHARED.lock().phase, Phase::Stopped);
    }
}
