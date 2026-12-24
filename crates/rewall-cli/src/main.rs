//! `rewall`: la línea de órdenes de ReWALL. Toda la lógica está en la biblioteca
//! (`rewall_cli::run`); aquí solo se le pasa el sistema real.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    // Antes que nada: se ejecuta elevado, así que desde aquí las DLL salen solo de System32.
    if rewall_sys::restrict_dll_search().is_err() {
        return ExitCode::FAILURE;
    }
    let system = rewall_cli::LiveSystem::new();
    let code = rewall_cli::run(
        std::env::args_os().skip(1),
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        &system,
    );
    ExitCode::from(code)
}
