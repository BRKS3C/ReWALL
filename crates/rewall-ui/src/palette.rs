//! Los colores de la ventana (D25 y R39): el tema propio con el fondo `terminal`, oscuro o claro como Windows,
//! y los del usuario en contraste alto. Los comprueba un test de contraste.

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
    /// El fondo `terminal`: un degradado casi liso, de arriba abajo.
    pub background: [Color; 3],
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

    /// WCAG AA para texto pequeño, y lo que ya se medía en el prototipo para el tema oscuro (D25).
    #[test]
    fn todo_texto_se_lee_sobre_donde_va() {
        for (palette, minimum) in [(Palette::DARK, 6.6), (Palette::LIGHT, 4.8)] {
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
        ];
        for color in used.into_iter().chain(palette.background) {
            assert!(own.contains(&color), "{color:?}");
        }
        assert!(palette.dark);
    }
}
