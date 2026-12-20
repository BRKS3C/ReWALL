//! La consola: avisar de Ctrl+C sin matar el proceso, para que `rewall why --watch` pueda
//! cancelar su suscripción a los eventos de WFP y salir limpio.
//!
//! Escribir texto no necesita nada de aquí: la biblioteca estándar de Rust ya escribe en
//! UTF-16 (`WriteConsoleW`) cuando la salida es una consola, así que los acentos se ven bien con
//! cualquier código de página, y en UTF-8 cuando va a un archivo o a una tubería (`SKILLS.md`,
//! "Entorno Windows: trampas").

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler};
use windows::core::BOOL;

/// Se pone a `true` cuando llega Ctrl+C o Ctrl+Break.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Si el manejador quedó instalado (una sola vez por proceso).
static INSTALLED: OnceLock<bool> = OnceLock::new();

/// El manejador: lo llama Windows en un hilo propio. Solo toca un atómico, sin cerrojos ni
/// memoria, y nunca entra en pánico.
unsafe extern "system" fn on_ctrl(ctrl_type: u32) -> BOOL {
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        INTERRUPTED.store(true, Ordering::SeqCst);
        // Atendido: Windows no termina el proceso.
        BOOL(1)
    } else {
        // Cerrar la ventana, cerrar la sesión o apagar: lo de siempre.
        BOOL(0)
    }
}

/// Aviso de Ctrl+C: mientras exista uno, Ctrl+C y Ctrl+Break no terminan el proceso; solo
/// encienden [`CtrlC::is_set`].
#[derive(Debug)]
pub struct CtrlC(());

impl CtrlC {
    /// Instala el manejador (la primera vez) y borra un Ctrl+C anterior. `None` si Windows no
    /// lo acepta: entonces Ctrl+C sigue terminando el proceso, como siempre.
    pub fn watch() -> Option<Self> {
        let installed = *INSTALLED.get_or_init(|| {
            // SAFETY: `on_ctrl` es una función `extern "system"` con la firma de
            // `PHANDLER_ROUTINE` que vive todo el proceso (es estática) y no se quita nunca.
            unsafe { SetConsoleCtrlHandler(Some(on_ctrl), true) }.is_ok()
        });
        installed.then(|| {
            INTERRUPTED.store(false, Ordering::SeqCst);
            Self(())
        })
    }

    /// `true` si se pulsó Ctrl+C (o Ctrl+Break) desde [`CtrlC::watch`].
    pub fn is_set(&self) -> bool {
        INTERRUPTED.load(Ordering::SeqCst)
    }
}

/// Envía Ctrl+Break al grupo de procesos `process_group`: un proceso creado con
/// `CREATE_NEW_PROCESS_GROUP` (su identificador es el del grupo) que comparte la consola con
/// este. Solo para los tests de administrador, que comprueban que `rewall why --watch` cancela
/// su suscripción y sale limpio. `false` si Windows no lo acepta.
#[cfg(feature = "test-support")]
pub fn send_ctrl_break(process_group: u32) -> bool {
    // SAFETY: solo recibe dos enteros; con un grupo que no comparte la consola, Windows
    // devuelve un error y no pasa nada.
    unsafe {
        windows::Win32::System::Console::GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, process_group)
    }
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn el_manejador_solo_atiende_ctrl_c_y_ctrl_break() {
        let watch = CtrlC::watch().expect("se instala el manejador");
        assert!(!watch.is_set());
        // SAFETY: se llama al manejador como lo haría Windows, con un tipo de evento.
        assert_eq!(
            unsafe { on_ctrl(2) },
            BOOL(0),
            "cerrar la ventana no se atiende"
        );
        assert!(!watch.is_set());
        // SAFETY: igual que antes.
        assert_eq!(unsafe { on_ctrl(CTRL_C_EVENT) }, BOOL(1));
        assert!(watch.is_set());
        // Un aviso nuevo empieza limpio.
        let again = CtrlC::watch().expect("ya estaba instalado");
        assert!(!again.is_set());
    }
}
