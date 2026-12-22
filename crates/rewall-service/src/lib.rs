//! El servicio de Windows de ReWALL (`PLANS.md`, "Servicio (fase 2)"). De momento arranca, espera y se
//! para (prompt 24).
//!
//! - [`main`]: lo que ejecuta `rewall-service.exe`, que arranca Windows.
//! - [`setup`]: instalarlo y quitarlo, para `rewall service install` y `rewall service uninstall`.

#![forbid(unsafe_code)]

pub mod setup;

use std::io::Write as _;
use std::process::ExitCode;
use std::time::Duration;

use rewall_sys::service::{self, Host};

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
    host.ready();
    host.wait_stop(Duration::MAX);
    Ok(())
}
