//! `rewall`: la línea de órdenes de ReWALL (`PLANS.md`, "Arquitectura" → "CLI (fase 1)").
//!
//! - `rewall why <programa>`: el diagnóstico sin evento (simulador de arbitraje).
//! - `rewall why --last` y `rewall why --watch`: los descartes del registro de WFP o en el
//!   momento, sin el ruido (R08).
//! - `rewall status`: proveedores y subcapas por peso, huérfanos, empates y la recogida de
//!   eventos (R09, R10).
//! - `--state <state.xml>`: analiza una copia de `netsh wfp show state`, sin administrador (R07).
//!
//! Toda la lógica está en [`run`], que recibe los argumentos, la salida y el sistema
//! ([`System`]), para poder testearla desde `rewall-tests` con un PC falso. `main.rs` solo la
//! llama con el sistema real ([`LiveSystem`]).

#![forbid(unsafe_code)]

mod args;
mod help;
mod resolve;
mod status_cmd;
mod system;
mod why;

use std::ffi::OsString;
use std::io::Write;

pub use system::{EventSource, LiveSystem, Next, System, SystemError};

use args::Command;
use rewall_diag::display_text;

/// Códigos de salida (también en la ayuda).
pub mod exit {
    /// Hecho (también si el programa está bloqueado: lo dice el texto).
    pub const OK: u8 = 0;
    /// No se pudo leer WFP, la copia o el registro de eventos.
    pub const ERROR: u8 = 1;
    /// Uso incorrecto: orden u opciones que no valen.
    pub const USAGE: u8 = 2;
    /// Hace falta una consola de administrador (o `--state`).
    pub const NEEDS_ADMIN: u8 = 3;
    /// No se encontró el programa.
    pub const NOT_FOUND: u8 = 4;
    /// Hay varios programas con ese nombre: hay que repetir la orden con la ruta.
    pub const AMBIGUOUS: u8 = 5;
}

/// La salida estándar y la de errores.
pub(crate) struct Io<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
}

impl Io<'_> {
    /// Escribe en la salida estándar. `false` si ya no se puede (la tubería se cerró).
    pub(crate) fn out(&mut self, text: &str) -> bool {
        self.out.write_all(text.as_bytes()).is_ok() && self.out.flush().is_ok()
    }

    /// Escribe en la salida de errores.
    pub(crate) fn err(&mut self, text: &str) {
        let _ = self.err.write_all(text.as_bytes());
        let _ = self.err.flush();
    }

    /// Un error: `rewall: <mensaje>` en la salida de errores, con el texto de fuera limpio.
    pub(crate) fn fail(&mut self, message: &str) {
        self.err(&format!("rewall: {}\n", display_text(message)));
    }
}

/// Ejecuta `rewall` con estos argumentos (sin el nombre del programa) y devuelve el código de
/// salida ([`exit`]). El texto va en UTF-8 a `out` y `err`; en una consola, la biblioteca
/// estándar lo escribe en UTF-16 y los acentos se ven bien con cualquier código de página.
pub fn run(
    args: impl IntoIterator<Item = OsString>,
    out: &mut dyn Write,
    err: &mut dyn Write,
    sys: &dyn System,
) -> u8 {
    let args: Vec<OsString> = args.into_iter().collect();
    let mut io = Io { out, err };
    match args::parse(&args) {
        Err(error) => {
            io.fail(&error.0);
            io.err("Para ver la ayuda: rewall --help\n");
            exit::USAGE
        }
        Ok(Command::Help) => {
            io.out(help::HELP);
            exit::OK
        }
        Ok(Command::Version) => {
            io.out(&format!("rewall {}\n", env!("CARGO_PKG_VERSION")));
            exit::OK
        }
        Ok(Command::Why(why)) => why::run(&why, &args, &mut io, sys),
        Ok(Command::Status(status)) => status_cmd::run(&status, &mut io, sys),
    }
}

/// Lee una copia de `netsh wfp show state`; si falla, lo dice y devuelve el código de salida.
pub(crate) fn read_copy(
    path: &std::path::Path,
    io: &mut Io<'_>,
) -> Result<rewall_model::WfpSnapshot, u8> {
    rewall_netsh::read_state_file(path).map_err(|e| {
        io.fail(&format!("no se pudo leer la copia de netsh: {e}"));
        exit::ERROR
    })
}

/// El nombre del archivo de una copia, para citarlo sin la carpeta (que puede llevar el nombre
/// del usuario).
pub(crate) fn copy_name(path: &std::path::Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    )
}

/// Comprueba que se puede leer WFP de este PC y lee su estado.
pub(crate) fn read_live(
    sys: &dyn System,
    io: &mut Io<'_>,
) -> Result<rewall_model::WfpSnapshot, u8> {
    if !sys.is_elevated() {
        io.err(help::NEEDS_ADMIN);
        return Err(exit::NEEDS_ADMIN);
    }
    sys.snapshot()
        .map_err(|e| system_error(&e, "el estado de WFP", io))
}

/// Dice un error del sistema y devuelve su código de salida.
pub(crate) fn system_error(error: &SystemError, what: &str, io: &mut Io<'_>) -> u8 {
    match error {
        SystemError::AccessDenied => {
            io.err(help::NEEDS_ADMIN);
            exit::NEEDS_ADMIN
        }
        SystemError::EventsDisabled => {
            io.err(help::EVENTS_DISABLED);
            exit::ERROR
        }
        SystemError::Other(message) => {
            io.fail(&format!("no se pudo leer {what}: {message}"));
            exit::ERROR
        }
    }
}
