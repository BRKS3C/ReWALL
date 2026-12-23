//! `rewall-ui.exe`: el icono de bandeja de ReWALL (R16). Arranca con la sesión del usuario, sin consola.
//! La ventana (prompt 32) será otro proceso de este mismo programa.

#![windows_subsystem = "windows"]
#![deny(unsafe_code)]

#[forbid(unsafe_code)]
mod app;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Antes que nada: desde aquí, las DLL salen solo de System32.
    if rewall_sys::ui::restrict_dll_search().is_err() {
        return ExitCode::FAILURE;
    }
    // Arranca y sale: lo usa el test que comprueba de dónde se cargan las DLL.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--check")
    {
        return ExitCode::SUCCESS;
    }
    app::run()
}
