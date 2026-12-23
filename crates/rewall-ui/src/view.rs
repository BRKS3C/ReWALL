//! Cómo se ve cada estado: el icono, su texto y el menú.

use rewall_model::Lang;
use rewall_sys::ui::{Menu, Row, View};

use crate::state::Status;
use crate::texts;

/// El logo, como en `assets/logo/`: cada estado tiene su silueta, no solo su color.
pub const ACTIVE: &[u8] = include_bytes!("../../../assets/logo/bandeja-activo.ico");
pub const BLOCKS: &[u8] = include_bytes!("../../../assets/logo/bandeja-bloqueos.ico");
pub const STOPPED: &[u8] = include_bytes!("../../../assets/logo/bandeja-parado.ico");

/// Las órdenes del menú.
pub const OPEN: u32 = 1;
pub const EXIT: u32 = 2;

/// "Abrir" y "Salir", en Segoe Fluent Icons (y en Segoe MDL2 Assets).
const OPEN_GLYPH: char = '\u{E8A7}';
const EXIT_GLYPH: char = '\u{E7E8}';

pub fn view(status: Status, lang: Lang) -> View {
    let icon = match status {
        Status::Working { new_blocks: 0 } => ACTIVE,
        Status::Working { .. } => BLOCKS,
        // Mientras no se sabe, tampoco parece que todo va bien.
        Status::Connecting | Status::Down(_) => STOPPED,
    };
    View {
        icon,
        tooltip: texts::tooltip(status, lang),
        menu: Menu {
            title: "ReWALL".to_owned(),
            status: texts::status(status, lang),
            rows: vec![
                Row::Item {
                    id: OPEN,
                    glyph: OPEN_GLYPH,
                    label: texts::open(lang).to_owned(),
                    // La ventana llega en el prompt 32.
                    enabled: false,
                },
                Row::Separator,
                Row::Item {
                    id: EXIT,
                    glyph: EXIT_GLYPH,
                    label: texts::exit(lang).to_owned(),
                    enabled: true,
                },
            ],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Down;

    const ALL: [Status; 7] = [
        Status::Connecting,
        Status::Working { new_blocks: 0 },
        Status::Working { new_blocks: 1 },
        Status::Working { new_blocks: 12 },
        Status::Down(Down::Stopped),
        Status::Down(Down::Unresponsive),
        Status::Down(Down::OtherVersion),
    ];

    #[test]
    fn cada_estado_su_icono() {
        let icon = |status| view(status, Lang::Es).icon;
        assert_eq!(icon(Status::Working { new_blocks: 0 }), ACTIVE);
        assert_eq!(icon(Status::Working { new_blocks: 3 }), BLOCKS);
        assert_eq!(icon(Status::Down(Down::Stopped)), STOPPED);
        assert_eq!(icon(Status::Down(Down::Unresponsive)), STOPPED);
        assert_eq!(icon(Status::Connecting), STOPPED);
        assert_ne!(ACTIVE, BLOCKS);
        assert_ne!(ACTIVE, STOPPED);
        assert_ne!(BLOCKS, STOPPED);
    }

    #[test]
    fn los_textos_en_los_dos_idiomas() {
        let tooltip = |status, lang| view(status, lang).tooltip;
        let working = Status::Working { new_blocks: 0 };
        assert_eq!(tooltip(working, Lang::Es), "ReWALL: Funcionando");
        assert_eq!(tooltip(working, Lang::En), "ReWALL: Running");
        let one = Status::Working { new_blocks: 1 };
        assert_eq!(view(one, Lang::Es).menu.status, "1 bloqueo nuevo");
        assert_eq!(view(one, Lang::En).menu.status, "1 new block");
        let many = Status::Working { new_blocks: 12 };
        assert_eq!(view(many, Lang::Es).menu.status, "12 bloqueos nuevos");
        assert_eq!(view(many, Lang::En).menu.status, "12 new blocks");
        let stopped = Status::Down(Down::Stopped);
        assert_eq!(
            tooltip(stopped, Lang::Es),
            "ReWALL: El servicio está parado"
        );
        assert_eq!(tooltip(stopped, Lang::En), "ReWALL: The service is stopped");
    }

    #[test]
    fn caben_en_el_icono_y_en_el_menu() {
        for status in ALL.into_iter().chain([Status::Working {
            new_blocks: u64::MAX,
        }]) {
            for lang in [Lang::Es, Lang::En] {
                let view = view(status, lang);
                // Windows corta el texto del icono a 127.
                assert!(
                    view.tooltip.encode_utf16().count() <= 127,
                    "{}",
                    view.tooltip
                );
                assert!(
                    view.menu.status.chars().count() <= 34,
                    "{}",
                    view.menu.status
                );
            }
        }
    }

    #[test]
    fn nunca_dice_que_va_bien_sin_servicio() {
        for status in ALL {
            if matches!(status, Status::Working { .. }) {
                continue;
            }
            for (lang, good) in [(Lang::Es, "Funcionando"), (Lang::En, "Running")] {
                assert!(!view(status, lang).tooltip.contains(good), "{status:?}");
            }
        }
    }

    #[test]
    fn abrir_esta_desactivado_hasta_que_haya_ventana_y_salir_no() {
        for lang in [Lang::Es, Lang::En] {
            let menu = view(Status::Connecting, lang).menu;
            let enabled: Vec<(u32, bool)> = menu
                .rows
                .iter()
                .filter_map(|row| match row {
                    Row::Item { id, enabled, .. } => Some((*id, *enabled)),
                    Row::Separator => None,
                })
                .collect();
            assert_eq!(enabled, [(OPEN, false), (EXIT, true)]);
        }
    }
}
