//! El servicio de Windows de ReWALL (`PLANS.md`, "Servicio (fase 2)").
//!
//! - [`main`]: lo que ejecuta `rewall-service.exe`, que arranca Windows.
//! - [`watch`]: recibe los descartes y los explica al momento.
//! - [`history`]: los guarda para que sobrevivan a un reinicio.
//! - [`setup`]: instalarlo y quitarlo, para `rewall service install` y `rewall service uninstall`.

#![forbid(unsafe_code)]

mod collection;
pub mod history;
pub mod setup;
pub mod watch;

use std::io::Write as _;
use std::process::ExitCode;
use std::time::SystemTime;

use rewall_model::UtcTime;
use rewall_sys::service::{self, Host};

use crate::history::History;
use crate::watch::{LiveSystem, watch};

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
    let mut history = history_of(host.name());
    watch(&LiveSystem::new(host), &mut history);
    history.close();
    Ok(())
}

/// El historial de un servicio, con el reloj del PC. Con el servicio en marcha es solo suyo.
pub fn history_of(service: &str) -> History {
    let clock = || UtcTime::from_system_time(SystemTime::now());
    History::open(history::of_service(service), Box::new(clock))
}
