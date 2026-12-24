//! El servicio de Windows de ReWALL (`PLANS.md`, "Servicio (fase 2)").
//!
//! - [`main`]: lo que ejecuta `rewall-service.exe`, que arranca Windows.
//! - [`watch`]: recibe los descartes y los explica al momento.
//! - [`history`]: los guarda para que sobrevivan a un reinicio.
//! - [`alerts`]: decide cuándo avisar de ellos.
//! - [`desk`]: junta el historial y los avisos.
//! - [`server`]: atiende el named pipe.
//! - [`setup`]: instalarlo y quitarlo, para `rewall service install` y `rewall service uninstall`.

#![forbid(unsafe_code)]

pub mod alerts;
mod collection;
pub mod desk;
pub mod history;
mod protected;
pub mod server;
pub mod setup;
pub mod watch;

pub use protected::Protected;

use std::io::Write as _;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime};

use rewall_diag::{Diagnosis, DropGroup};
use rewall_ipc::BlockId;
use rewall_model::UtcTime;
use rewall_sys::pipe::{Endpoint, Installation};
use rewall_sys::service::{self, Host};

use crate::alerts::Alerts;
use crate::desk::{Desk, SharedDesk};
use crate::history::{Clock, History};
use crate::server::{Hub, LiveSources, Server};
use crate::watch::{Health, Listener, LiveSystem, System as _, watch};

/// El nombre del servicio y el de su carpeta en `%ProgramFiles%`.
pub const NAME: &str = "ReWALL";

/// Su programa.
pub const SERVICE_PROGRAM: &str = "rewall-service.exe";

/// Hace de servicio hasta que Windows lo para. Ejecutado a mano, lo dice y sale con un error.
pub fn main() -> ExitCode {
    match service::run(serve) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let error = error.text(rewall_sys::ui_lang());
            // `eprintln!` entraría en pánico si no se puede escribir.
            let _ = writeln!(std::io::stderr(), "rewall-service: {error}");
            ExitCode::FAILURE
        }
    }
}

fn serve(host: &Host) -> Result<(), u32> {
    // Antes de decir que ha arrancado: quien instala suelta `rewall-ui.exe` en cuanto lo oye (I56). Sin saber
    // dónde está instalado, el pipe se atiende igual, pero nadie puede cambiar nada.
    let installation = Installation::of_this_program().ok();
    // También sin WFP: el servicio sigue intentándolo, y mientras tanto puede decir qué pasa.
    host.ready();
    let system = LiveSystem::new(host);
    let folder = history::of_service(host.name());
    let hub = Arc::new(Hub::default());
    let to = Arc::clone(&hub);
    let desk = Desk::shared(
        History::open(folder.clone(), clock()),
        Alerts::open(folder.ok()),
        system.protected(),
        Instant::now,
        move |delivery| to.post(delivery),
    );
    let desk = Arc::new(Mutex::new(desk));
    let server = Server::new(
        Arc::clone(&desk),
        hub,
        LiveSources::new(installation.as_ref()),
        system.protected(),
        Instant::now,
    );
    // Si no se puede crear su hilo, se sigue vigilando.
    let endpoint = Endpoint::of_service(host.name());
    let pipe = server::listen(Arc::new(server), endpoint, installation);
    watch(&system, &mut Watched(Arc::clone(&desk)));
    if let Ok(pipe) = pipe {
        pipe.stop();
    }
    lock(&desk).close();
    Ok(())
}

/// Lo que vigila el servicio va al historial y a los avisos, que también usa el pipe: se coge solo lo que
/// dura cada llamada.
struct Watched(Arc<Mutex<SharedDesk>>);

fn lock(desk: &Mutex<SharedDesk>) -> MutexGuard<'_, SharedDesk> {
    desk.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Listener for Watched {
    fn explained(&mut self, group: &DropGroup, diagnosis: Diagnosis) -> Option<BlockId> {
        lock(&self.0).explained(group, diagnosis)
    }

    fn repeated(&mut self, id: BlockId, time: UtcTime) -> bool {
        lock(&self.0).repeated(id, time)
    }

    fn tick(&mut self) {
        lock(&self.0).tick();
    }

    fn health(&mut self, health: &Health) {
        lock(&self.0).health(health);
    }
}

fn clock() -> Clock {
    Box::new(|| UtcTime::from_system_time(SystemTime::now()))
}

/// El historial de un servicio, con el reloj del PC. Con el servicio en marcha es solo suyo.
pub fn history_of(service: &str) -> History {
    History::open(history::of_service(service), clock())
}
