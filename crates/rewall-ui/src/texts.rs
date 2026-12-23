//! Lo que dice la bandeja (R42).

use rewall_model::{Lang, tr};

use crate::state::{Down, Status};

pub mod window;

/// La línea de estado del menú.
pub fn status(status: Status, lang: Lang) -> String {
    let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
    match status {
        Status::Connecting => fixed("Conectando con el servicio…", "Connecting to the service…"),
        Status::Working { new_blocks: 0 } => fixed("Funcionando", "Running"),
        Status::Working { new_blocks: 1 } => fixed("1 bloqueo nuevo", "1 new block"),
        // Cualquiera puede provocar bloqueos sin parar: la cuenta no crece sin fin.
        Status::Working { new_blocks } if new_blocks > 99 => {
            fixed("Más de 99 bloqueos nuevos", "More than 99 new blocks")
        }
        Status::Working { new_blocks } => tr!(
            lang,
            "{new_blocks} bloqueos nuevos",
            "{new_blocks} new blocks"
        ),
        Status::Down(Down::Stopped) => fixed("El servicio está parado", "The service is stopped"),
        Status::Down(Down::Unresponsive) => {
            fixed("El servicio no responde", "The service is not responding")
        }
        Status::Down(Down::OtherVersion) => fixed(
            "El servicio es de otra versión",
            "The service is another version",
        ),
    }
}

/// El texto del icono.
pub fn tooltip(of: Status, lang: Lang) -> String {
    let status = status(of, lang);
    format!("ReWALL: {status}")
}

pub fn open(lang: Lang) -> &'static str {
    lang.pick("Abrir ReWALL", "Open ReWALL")
}

pub fn exit(lang: Lang) -> &'static str {
    lang.pick("Salir", "Exit")
}
