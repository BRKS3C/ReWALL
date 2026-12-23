//! Los colores de la ventana (D25, D30 y R39): el tema propio, oscuro o claro, el de terminal (`hacker`), el
//! de Windows para su fondo, y los del usuario en contraste alto. Los comprueba un test de contraste.

use crate::settings::{Background, Settings, Theme};

/// Un color sRGB con su opacidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color(pub u8, pub u8, pub u8, pub u8);

const fn rgb(hex: u32) -> Color {
    rgba(hex, 255)
}

const fn rgba(hex: u32, alpha: u8) -> Color {
    let [_, r, g, b] = hex.to_be_bytes();
    Color(r, g, b, alpha)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub dark: bool,
    /// El color de base: un degradado casi liso, de arriba abajo.
    pub background: [Color; 3],
    /// Los trazos brillantes de los fondos, y los de lo bloqueado.
    pub glow: Color,
    pub danger: Color,
    pub card: Color,
    pub border: Color,
    pub button_border: Color,
    /// La fila elegida, y su texto.
    pub selected: Color,
    pub selected_text: Color,
    pub hover: Color,
    pub text: Color,
    pub text_2: Color,
    /// Barras y esquinas.
    pub accent: Color,
    /// El acento cuando es el color de un texto.
    pub accent_text: Color,
    pub on_accent: Color,
    pub critical: Color,
    pub critical_card: Color,
    pub warning: Color,
    pub warning_card: Color,
}

/// Los colores que el usuario elige para el contraste alto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct System {
    pub window: Color,
    pub text: Color,
    pub highlight: Color,
    pub highlight_text: Color,
    pub link: Color,
}

impl Palette {
    /// Negro verdoso (D25).
    pub const DARK: Self = Self {
        dark: true,
        background: [rgb(0x0A1A12), rgb(0x06100B), rgb(0x030806)],
        glow: rgb(0x7CFFBA),
        danger: rgb(0xFF5C5C),
        card: rgba(0x0A1812, 0xEB),
        border: rgba(0x1EDC7E, 0x38),
        button_border: rgba(0x1EDC7E, 0x73),
        selected: rgba(0x113323, 0xF2),
        selected_text: rgb(0xE8F7EE),
        hover: rgba(0x0E241A, 0xF0),
        text: rgb(0xE8F7EE),
        text_2: rgb(0xA6C7B4),
        accent: rgb(0x1EDC7E),
        accent_text: rgb(0x1EDC7E),
        on_accent: rgb(0x04140C),
        critical: rgb(0xFF8F8F),
        critical_card: rgba(0x2E1012, 0xF0),
        warning: rgb(0xFFC857),
        warning_card: rgba(0x3A2A08, 0xF5),
    };

    /// El mismo dibujo en claro, con el verde de marca de claro (D24).
    pub const LIGHT: Self = Self {
        dark: false,
        background: [rgb(0xF2F8F4), rgb(0xEBF4EE), rgb(0xE4F0E8)],
        glow: rgb(0x00904D),
        danger: rgb(0xC0392B),
        card: rgba(0xFFFFFF, 0xF0),
        border: rgba(0x007A41, 0x40),
        button_border: rgba(0x007A41, 0x80),
        selected: rgb(0xCFE9DA),
        selected_text: rgb(0x0C1F15),
        hover: rgb(0xE0F1E8),
        text: rgb(0x0C1F15),
        text_2: rgb(0x3F584A),
        accent: rgb(0x007A41),
        accent_text: rgb(0x006837),
        on_accent: rgb(0xFFFFFF),
        critical: rgb(0xB3261E),
        critical_card: rgb(0xFDECEA),
        warning: rgb(0x7D4700),
        warning_card: rgb(0xFFF1D1),
    };

    /// Fósforo verde sobre negro, para el tema `hacker`.
    pub const HACKER: Self = Self {
        dark: true,
        background: [rgb(0x000A03), rgb(0x000501), rgb(0x000000)],
        glow: rgb(0xB6FFD9),
        danger: rgb(0xFF4D4D),
        card: rgba(0x001208, 0xF0),
        border: rgba(0x33FF99, 0x55),
        button_border: rgba(0x33FF99, 0x99),
        selected: rgba(0x0A3A1F, 0xF5),
        selected_text: rgb(0xD5FFE6),
        hover: rgba(0x062A14, 0xF5),
        text: rgb(0xB8FFD0),
        text_2: rgb(0x6BE89A),
        accent: rgb(0x33FF99),
        accent_text: rgb(0x33FF99),
        on_accent: rgb(0x001A0A),
        critical: rgb(0xFF8A8A),
        critical_card: rgba(0x240607, 0xF5),
        warning: rgb(0xFFD060),
        warning_card: rgba(0x2A1C00, 0xF5),
    };

    /// Los de Windows 11 en oscuro, con el verde de marca, para el fondo `sistema` (D25).
    pub const WINDOWS_DARK: Self = Self {
        dark: true,
        background: [rgb(0x202020); 3],
        glow: rgb(0x1EDC7E),
        danger: rgb(0xFF99A4),
        card: rgba(0x2D2D2D, 0xF2),
        border: rgba(0xFFFFFF, 0x18),
        button_border: rgba(0xFFFFFF, 0x45),
        selected: rgb(0x3A3A3A),
        selected_text: rgb(0xFFFFFF),
        hover: rgb(0x353535),
        text: rgb(0xFFFFFF),
        text_2: rgb(0xCFCFCF),
        accent: rgb(0x1EDC7E),
        accent_text: rgb(0x1EDC7E),
        on_accent: rgb(0x04140C),
        critical: rgb(0xFF99A4),
        critical_card: rgb(0x442726),
        warning: rgb(0xFCE100),
        warning_card: rgb(0x433519),
    };

    /// Los de Windows 11 en claro.
    pub const WINDOWS_LIGHT: Self = Self {
        dark: false,
        background: [rgb(0xF3F3F3); 3],
        glow: rgb(0x007A41),
        danger: rgb(0xC42B1C),
        card: rgba(0xFFFFFF, 0xF0),
        border: rgba(0x000000, 0x18),
        button_border: rgba(0x000000, 0x45),
        selected: rgb(0xE2E2E2),
        selected_text: rgb(0x1A1A1A),
        hover: rgb(0xEDEDED),
        text: rgb(0x1A1A1A),
        text_2: rgb(0x505050),
        accent: rgb(0x007A41),
        accent_text: rgb(0x006837),
        on_accent: rgb(0xFFFFFF),
        critical: rgb(0xB3261E),
        critical_card: rgb(0xFDE7E9),
        warning: rgb(0x7D4700),
        warning_card: rgb(0xFFF4CE),
    };

    /// Contraste alto: solo los colores del usuario, sin transparencias ni degradados.
    pub fn high_contrast(system: System) -> Self {
        let System {
            window,
            text,
            highlight,
            highlight_text,
            link,
        } = system;
        Self {
            dark: luminance(window) < 0.5,
            background: [window; 3],
            glow: text,
            danger: text,
            card: window,
            border: text,
            button_border: text,
            selected: highlight,
            selected_text: highlight_text,
            hover: window,
            text,
            text_2: text,
            accent: highlight,
            accent_text: link,
            on_accent: highlight_text,
            critical: text,
            critical_card: window,
            warning: text,
            warning_card: window,
        }
    }
}

/// Cómo se ve la ventana con esos ajustes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Look {
    pub palette: Palette,
    pub background: Background,
    /// Con el dibujo y las letras del tema propio (esquinas, `>` en los rótulos), y no las de Windows.
    pub own: bool,
    /// Todo en letra de máquina.
    pub terminal_font: bool,
}

/// El tema elige claro u oscuro; el fondo, si los colores son los propios o los de Windows. `windows_dark` es
/// lo que dice Windows de las aplicaciones.
pub fn look(settings: Settings, windows_dark: bool) -> Look {
    let Settings { background, theme } = settings;
    let dark = match theme {
        Theme::System => windows_dark,
        Theme::Light => false,
        Theme::Dark | Theme::Hacker => true,
    };
    let hacker = theme == Theme::Hacker;
    let palette = match (background, dark) {
        _ if hacker => Palette::HACKER,
        (Background::System, true) => Palette::WINDOWS_DARK,
        (Background::System, false) => Palette::WINDOWS_LIGHT,
        (_, true) => Palette::DARK,
        (_, false) => Palette::LIGHT,
    };
    Look {
        palette,
        background,
        own: hacker || background != Background::System,
        terminal_font: hacker,
    }
}

/// `over` encima de `under`, que es opaco.
pub fn blend(over: Color, under: Color) -> Color {
    let alpha = u32::from(over.3);
    let mix =
        |a: u8, b: u8| ((u32::from(a) * alpha + u32::from(b) * (255 - alpha) + 127) / 255) as u8;
    Color(
        mix(over.0, under.0),
        mix(over.1, under.1),
        mix(over.2, under.2),
        255,
    )
}

/// Luminancia relativa (WCAG 2).
fn luminance(color: Color) -> f64 {
    let channel = |v: u8| {
        let v = f64::from(v) / 255.0;
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(color.0) + 0.7152 * channel(color.1) + 0.0722 * channel(color.2)
}

/// Contraste entre dos colores opacos, de 1 a 21.
pub fn contrast(a: Color, b: Color) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [(Palette, f64); 5] = [
        (Palette::DARK, 6.6),
        (Palette::LIGHT, 4.8),
        (Palette::HACKER, 6.6),
        (Palette::WINDOWS_DARK, 4.5),
        (Palette::WINDOWS_LIGHT, 4.5),
    ];

    /// WCAG AA para texto pequeño, y lo que ya se medía en el prototipo para el tema oscuro (D25).
    #[test]
    fn todo_texto_se_lee_sobre_donde_va() {
        for (palette, minimum) in ALL {
            for background in palette.background {
                let card = blend(palette.card, background);
                let pairs = [
                    ("texto", palette.text, card),
                    ("texto suelto", palette.text, background),
                    ("secundario", palette.text_2, card),
                    ("secundario suelto", palette.text_2, background),
                    (
                        "elegido",
                        palette.selected_text,
                        blend(palette.selected, background),
                    ),
                    (
                        "secundario elegido",
                        palette.text_2,
                        blend(palette.selected, background),
                    ),
                    ("encima", palette.text_2, blend(palette.hover, background)),
                    ("acento", palette.accent_text, card),
                    ("acento suelto", palette.accent_text, background),
                    ("sobre acento", palette.on_accent, palette.accent),
                    (
                        "crítico",
                        palette.critical,
                        blend(palette.critical_card, background),
                    ),
                    (
                        "texto crítico",
                        palette.text,
                        blend(palette.critical_card, background),
                    ),
                    (
                        "aviso",
                        palette.warning,
                        blend(palette.warning_card, background),
                    ),
                    (
                        "texto de aviso",
                        palette.text,
                        blend(palette.warning_card, background),
                    ),
                ];
                for (name, text, under) in pairs {
                    let got = contrast(text, under);
                    assert!(
                        got >= minimum,
                        "{name} (oscuro: {}): {got:.2}",
                        palette.dark
                    );
                }
            }
        }
    }

    /// Todo el texto va sobre una tarjeta, así que lo que haya dibujado debajo (R44) solo se nota a través de
    /// ella: se prueba con cada color con el que se dibuja, y con lo que puede poner Mica detrás.
    #[test]
    fn todo_texto_se_lee_tambien_con_un_fondo_dibujado_o_mica_debajo() {
        for (palette, _) in ALL {
            let mut under = vec![palette.accent, palette.glow, palette.danger];
            under.extend(palette.background);
            // Lo más claro y lo más oscuro que puede dar Mica en cada modo.
            under.extend(if palette.dark {
                [rgb(0x1C1C1C), rgb(0x404040)]
            } else {
                [rgb(0xE5E5E5), rgb(0xFFFFFF)]
            });
            for under in under {
                let card = |color| blend(color, under);
                let pairs = [
                    ("texto", palette.text, card(palette.card)),
                    ("secundario", palette.text_2, card(palette.card)),
                    ("acento", palette.accent_text, card(palette.card)),
                    ("elegido", palette.selected_text, card(palette.selected)),
                    ("secundario elegido", palette.text_2, card(palette.selected)),
                    ("encima", palette.text_2, card(palette.hover)),
                    ("crítico", palette.critical, card(palette.critical_card)),
                    ("aviso", palette.warning, card(palette.warning_card)),
                ];
                for (name, text, under_text) in pairs {
                    let got = contrast(text, under_text);
                    assert!(
                        got >= 4.5,
                        "{name} sobre {under:?} (oscuro: {}): {got:.2}",
                        palette.dark
                    );
                }
            }
        }
    }

    #[test]
    fn el_tema_decide_claro_u_oscuro_y_el_fondo_de_quien_son_los_colores() {
        let of = |background, theme, dark| look(Settings { background, theme }, dark);
        // De fábrica, lo de siempre (D25 y D30).
        let default = of(Background::Wall, Theme::System, true);
        assert_eq!(default.palette, Palette::DARK);
        assert!(default.own && !default.terminal_font);
        assert_eq!(
            of(Background::Wall, Theme::System, false).palette,
            Palette::LIGHT
        );
        for windows_dark in [true, false] {
            assert_eq!(
                of(Background::Radar, Theme::Light, windows_dark).palette,
                Palette::LIGHT
            );
            assert_eq!(
                of(Background::Radar, Theme::Dark, windows_dark).palette,
                Palette::DARK
            );
            for background in Background::ALL {
                let hacker = of(background, Theme::Hacker, windows_dark);
                assert_eq!(hacker.palette, Palette::HACKER);
                assert!(hacker.own && hacker.terminal_font);
            }
        }
        let windows = of(Background::System, Theme::System, false);
        assert_eq!(windows.palette, Palette::WINDOWS_LIGHT);
        assert!(!windows.own);
        assert_eq!(
            of(Background::System, Theme::Dark, false).palette,
            Palette::WINDOWS_DARK
        );
    }

    #[test]
    fn en_contraste_alto_solo_hay_colores_del_usuario() {
        let system = System {
            window: Color(0, 0, 0, 255),
            text: Color(255, 255, 255, 255),
            highlight: Color(0x1A, 0xEB, 0xFF, 255),
            highlight_text: Color(0, 0, 0, 255),
            link: Color(0xFF, 0xFF, 0, 255),
        };
        let palette = Palette::high_contrast(system);
        let own = [
            system.window,
            system.text,
            system.highlight,
            system.highlight_text,
            system.link,
        ];
        let used = [
            palette.card,
            palette.border,
            palette.button_border,
            palette.selected,
            palette.selected_text,
            palette.hover,
            palette.text,
            palette.text_2,
            palette.accent,
            palette.accent_text,
            palette.on_accent,
            palette.critical,
            palette.critical_card,
            palette.warning,
            palette.warning_card,
            palette.glow,
            palette.danger,
        ];
        for color in used.into_iter().chain(palette.background) {
            assert!(own.contains(&color), "{color:?}");
        }
        assert!(palette.dark);
    }
}
