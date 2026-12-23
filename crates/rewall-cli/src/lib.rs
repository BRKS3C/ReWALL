//! `rewall`: la línea de órdenes de ReWALL (`PLANS.md`, "Arquitectura" → "CLI (fase 1)").
//!
//! - `rewall why <programa>`: el diagnóstico sin evento (simulador de arbitraje).
//! - `rewall why --last` y `rewall why --watch`: los descartes del registro de WFP o en el
//!   momento, sin el ruido (R08).
//! - `rewall status`: proveedores y subcapas por peso, huérfanos, empates y la recogida de
//!   eventos (R09, R10).
//! - `rewall log`: el historial de bloqueos del servicio.
//! - `rewall service install` y `uninstall`: poner y quitar ReWALL durante el desarrollo.
//!
//! Con el servicio en marcha, `status`, `why <programa>` y `why --last` se lo preguntan a él y no
//! necesitan administrador.
//! - `--state <state.xml>`: analiza una copia de `netsh wfp show state`, sin administrador (R07).
//!
//! Toda la lógica está en [`run`], que recibe los argumentos, la salida y el sistema
//! ([`System`]), para poder testearla desde `rewall-tests` con un PC falso. `main.rs` solo la
//! llama con el sistema real ([`LiveSystem`]).
//!
//! Todo sale en el idioma que da el sistema ([`System::lang`]): el de Windows del usuario (R42). Los
//! textos de la CLI están juntos en `texts.rs`.

#![forbid(unsafe_code)]

mod args;
mod log_cmd;
mod resolve;
mod service;
mod service_cmd;
mod status_cmd;
mod system;
mod texts;
mod why;

use std::ffi::OsString;
use std::io::Write;

pub use system::{EventSource, LiveSystem, Next, ServiceError, System, SystemError};

use args::Command;
use rewall_diag::display_text;
use rewall_model::Lang;
use texts::{WfpPart, help, usage};

/// Códigos de salida (también en la ayuda).
pub mod exit {
    /// Hecho (también si el programa está bloqueado: lo dice el texto).
    pub const OK: u8 = 0;
    /// No se pudo leer WFP, la copia o el registro de eventos, o instalar o quitar el servicio.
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

/// La salida estándar y la de errores, y el idioma en el que se escribe.
pub(crate) struct Io<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    pub(crate) lang: Lang,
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
    let lang = sys.lang();
    let mut io = Io { out, err, lang };
    match args::parse(&args) {
        Err(error) => {
            io.fail(&error.text(lang));
            io.err(&format!("{}\n", usage::see_help(lang)));
            exit::USAGE
        }
        Ok(Command::Help) => {
            io.out(help::help(lang));
            exit::OK
        }
        Ok(Command::Version) => {
            io.out(&format!("rewall {}\n", env!("CARGO_PKG_VERSION")));
            exit::OK
        }
        Ok(Command::Why(why)) => why::run(&why, &args, &mut io, sys),
        Ok(Command::Status(status)) => status_cmd::run(&status, &mut io, sys),
        Ok(Command::Log(log)) => log_cmd::run(&log, &mut io, sys),
        Ok(Command::Service(action)) => service_cmd::run(action, &mut io, sys),
    }
}

/// Lee una copia de `netsh wfp show state`; si falla, lo dice y devuelve el código de salida.
///
/// La ruta la escribe el usuario, pero puede estar en una carpeta donde escribe otra cuenta. Por
/// eso los bytes se leen con [`rewall_sys::read_local_file`] (solo de una unidad local, sin
/// seguir enlaces, sin esperar al dueño de un oplock y sin que nadie la escriba mientras tanto)
/// y después se analizan ([`rewall_netsh::parse_state`]). Una ruta relativa se completa antes
/// con la carpeta actual (`std::path::absolute`, que no abre nada).
pub(crate) fn read_copy(
    path: &std::path::Path,
    io: &mut Io<'_>,
) -> Result<rewall_model::WfpSnapshot, u8> {
    let bytes = std::path::absolute(path)
        .map_err(|e| e.to_string())
        .and_then(|full| {
            rewall_sys::read_local_file(&full, rewall_netsh::MAX_STATE_BYTES)
                .map_err(|e| e.reason.text(io.lang))
        });
    let snapshot =
        bytes.and_then(|bytes| rewall_netsh::parse_state(&bytes).map_err(|e| e.text(io.lang)));
    snapshot.map_err(|reason| {
        io.fail(&texts::copy_unreadable(io.lang, path, &reason));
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

/// Comprueba que se puede leer WFP de este PC; si no, lo dice y devuelve el código de salida.
pub(crate) fn require_admin(sys: &dyn System, io: &mut Io<'_>) -> Result<(), u8> {
    if sys.is_elevated() {
        return Ok(());
    }
    io.err(help::needs_admin(io.lang));
    Err(exit::NEEDS_ADMIN)
}

/// Comprueba que se puede leer WFP de este PC y lee su estado.
pub(crate) fn read_live(
    sys: &dyn System,
    io: &mut Io<'_>,
) -> Result<rewall_model::WfpSnapshot, u8> {
    require_admin(sys, io)?;
    sys.snapshot()
        .map_err(|e| system_error(&e, WfpPart::State, io))
}

/// Dice un error del sistema y devuelve su código de salida.
pub(crate) fn system_error(error: &SystemError, part: WfpPart, io: &mut Io<'_>) -> u8 {
    match error {
        SystemError::AccessDenied => {
            io.err(help::needs_admin(io.lang));
            exit::NEEDS_ADMIN
        }
        SystemError::EventsDisabled => {
            io.err(help::events_disabled(io.lang));
            exit::ERROR
        }
        reason => {
            io.fail(&texts::wfp_unreadable(io.lang, part, reason));
            exit::ERROR
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use rewall_sys::test_support::{Oplock, query_with_oplock};

    use super::*;

    /// La copia real del caso amwall (`tests/fixtures`).
    fn fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(r"..\..\tests\fixtures\wfp\2026-12-18-amwall\state.xml")
    }

    /// Lee la copia como `--state`: el código de salida si falla, con lo que dijo.
    fn read(path: &Path) -> Result<(), (u8, String)> {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let result = read_copy(
            path,
            &mut Io {
                out: &mut out,
                err: &mut err,
                lang: Lang::Es,
            },
        );
        result
            .map(|_| ())
            .map_err(|code| (code, String::from_utf8_lossy(&err).into_owned()))
    }

    /// Una carpeta temporal con `destino\state.xml` (la copia del caso amwall) y `Enlace`, un
    /// *junction* a `destino` (`mklink /J` no pide privilegios). Se borra al soltarla;
    /// `remove_dir_all` borra el *junction*, no lo que hay detrás.
    struct CopyTree {
        root: PathBuf,
    }

    impl CopyTree {
        fn new(tag: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("ReWALL-cli-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let target = root.join("destino");
            std::fs::create_dir_all(&target).expect("se crea la carpeta temporal");
            std::fs::copy(fixture(), target.join("state.xml")).expect("se copia el fixture");
            let status = std::process::Command::new("cmd")
                .arg("/c")
                .arg("mklink")
                .arg("/J")
                .arg(root.join("Enlace"))
                .arg(&target)
                .stdout(std::process::Stdio::null())
                .status()
                .expect("se ejecuta mklink");
            assert!(status.success(), "mklink /J no pide privilegios");
            Self { root }
        }

        fn copy(&self) -> PathBuf {
            self.root.join(r"destino\state.xml")
        }
    }

    impl Drop for CopyTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    // --- La copia de `--state` (hallazgos X-e3ce282cb3 y X-ed8fda0091) ----------------------
    //
    // La ruta de la copia puede estar en una carpeta donde escribe otra cuenta. Si se siguiera un
    // enlace, un enlace simbólico a `\\atacante\recurso` haría que Windows se autenticara ante él
    // con la cuenta de quien ejecuta `rewall` (el enlace a la red se prueba en los tests de
    // administrador). Y el dueño de la copia podría colgar `rewall` con un oplock.

    #[test]
    fn la_copia_no_se_lee_a_traves_de_un_enlace() {
        let tree = CopyTree::new("enlace");
        assert_eq!(read(&tree.copy()), Ok(()), "sin enlace, la copia se lee");
        let (code, err) =
            read(&tree.root.join(r"Enlace\state.xml")).expect_err("el enlace no se sigue");
        assert_eq!(code, exit::ERROR);
        // El motivo entero: la carpeta temporal también lleva la palabra «enlace».
        assert!(err.contains("ReWALL no sigue enlaces"), "{err}");
    }

    #[test]
    fn una_copia_con_un_oplock_no_cuelga_rewall() {
        let tree = CopyTree::new("oplock");
        let path = tree.copy();
        let oplock = Oplock::read_write_handle(&path).expect("se concede el oplock");
        let (code, err) = query_with_oplock(oplock, move || read(&path))
            .expect_err("con el oplock de otro, no se lee");
        assert_eq!(code, exit::ERROR);
        assert!(err.contains("no espera a que lo suelte"), "{err}");
    }

    #[test]
    fn la_copia_se_lee_con_una_ruta_relativa() {
        // `cargo test` ejecuta los tests de este crate en su carpeta.
        let relative = Path::new(r"..\..\tests\fixtures\wfp\2026-12-18-amwall\state.xml");
        assert_eq!(read(relative), Ok(()));
    }
}
