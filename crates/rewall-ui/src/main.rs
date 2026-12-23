//! `rewall-ui.exe`: el icono de bandeja de ReWALL (R16). Arranca con la sesión del usuario, sin consola.
//! La ventana (D18) es otro proceso de este mismo programa: `--window`, con un bloqueo o sin él.

#![windows_subsystem = "windows"]
#![deny(unsafe_code)]

#[forbid(unsafe_code)]
mod app;
mod window;

use std::process::ExitCode;

use rewall_ui::args::{self, Start};

fn main() -> ExitCode {
    // Antes que nada: desde aquí, las DLL salen solo de System32.
    if rewall_sys::ui::restrict_dll_search().is_err() {
        return ExitCode::FAILURE;
    }
    match args::start(std::env::args_os().skip(1)) {
        Start::Tray => app::run(),
        // Arranca y sale: lo usa el test que comprueba de dónde se cargan las DLL.
        Start::Check => ExitCode::SUCCESS,
        Start::Window(block) => window::run(block),
        Start::Refused => ExitCode::FAILURE,
    }
}
