//! El servicio de Windows de ReWALL (`PLANS.md`, "Servicio (fase 2)").
//!
//! - [`main`]: lo que ejecuta `rewall-service.exe`, que arranca Windows.
//! - [`watch`]: recibe los descartes y los explica al momento.
//! - [`setup`]: instalarlo y quitarlo, para `rewall service install` y `rewall service uninstall`.

#![forbid(unsafe_code)]

mod collection;
pub mod setup;
pub mod watch;

use std::io::Write as _;
use std::process::ExitCode;

use rewall_diag::{Diagnosis, DropGroup};
use rewall_sys::service::{self, Host};

use crate::watch::{Health, Listener, LiveSystem, watch};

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
    watch(&LiveSystem::new(host), &mut Nobody);
    Ok(())
}

/// Todavía no hay a quién contárselo: el historial llega en el prompt 26 y el named pipe, en el 28.
struct Nobody;

impl Listener for Nobody {
    fn explained(&mut self, _: &DropGroup, _: Diagnosis) {}
    fn health(&mut self, _: &Health) {}
}
