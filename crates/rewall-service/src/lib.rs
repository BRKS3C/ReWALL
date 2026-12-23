//! El servicio de Windows de ReWALL (`PLANS.md`, "Servicio (fase 2)").
//!
//! - [`main`]: lo que ejecuta `rewall-service.exe`, que arranca Windows.
//! - [`watch`]: recibe los descartes y los explica al momento.
//! - [`history`]: los guarda para que sobrevivan a un reinicio.
//! - [`alerts`]: decide cuándo avisar de ellos.
//! - [`desk`]: junta el historial y los avisos.
//! - [`setup`]: instalarlo y quitarlo, para `rewall service install` y `rewall service uninstall`.

#![forbid(unsafe_code)]

pub mod alerts;
mod collection;
pub mod desk;
pub mod history;
mod protected;
pub mod setup;
pub mod watch;

pub use protected::Protected;

use std::io::Write as _;
use std::process::ExitCode;
use std::time::{Instant, SystemTime};

use rewall_model::UtcTime;
use rewall_sys::service::{self, Host};

use crate::alerts::Alerts;
use crate::desk::Desk;
use crate::history::{Clock, History};
use crate::watch::{LiveSystem, System as _, watch};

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
    // También sin WFP: el servicio sigue intentándolo, y mientras tanto puede decir qué pasa.
    host.ready();
    let system = LiveSystem::new(host);
    let folder = history::of_service(host.name());
    let mut desk = Desk::new(
        History::open(folder.clone(), clock()),
        Alerts::open(folder.ok()),
        system.protected(),
        Instant::now,
        // Los entrega por el pipe el prompt 28.
        |_| {},
    );
    watch(&system, &mut desk);
    desk.close();
    Ok(())
}

fn clock() -> Clock {
    Box::new(|| UtcTime::from_system_time(SystemTime::now()))
}

/// El historial de un servicio, con el reloj del PC. Con el servicio en marcha es solo suyo.
pub fn history_of(service: &str) -> History {
    History::open(history::of_service(service), clock())
}
