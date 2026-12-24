//! Textos de fuera, listos para una consola.
//!
//! Los nombres y descripciones de WFP los escribe quien creó el filtro, y la API en vivo
//! (`rewall_sys::wfp`) los da tal cual: pueden traer caracteres de control (ESC empieza las
//! secuencias que mueven el cursor o cambian los colores de una consola) o de dirección del texto
//! (U+202E le da la vuelta a lo que sigue). Una copia de netsh no trae controles, pero sí puede
//! traer cambios de dirección. Antes de imprimir un texto de fuera se limpia con
//! [`display_text`] (revisión de seguridad del prompt 11, `THREAT-MODEL.md`).

use std::fmt::Write as _;

/// `true` si el carácter cambia la dirección del texto (marcas, incrustaciones, sustituciones y
/// aislamientos de Unicode), como en `clean_text` de `rewall-sys`.
pub(crate) fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// `true` si es U+2028 (separador de línea) o U+2029 (separador de párrafo): Rust no los tiene
/// por caracteres de control, pero algunas consolas de Windows podrían tomarlos como un salto
/// de línea (sin comprobar), así que se tratan como si lo fueran (endurecimiento del prompt
/// 14c3).
fn is_separator(c: char) -> bool {
    matches!(c, '\u{2028}' | '\u{2029}')
}

/// `true` si una consola lo pinta en blanco y Unicode no lo cuenta como espacio: el braille sin
/// puntos y los rellenos del hangul. Con ellos se rellenaba una línea hasta que lo que seguía
/// empezaba la siguiente (auditoría de la fase 2, X-6368065c8d).
fn is_blank(c: char) -> bool {
    matches!(
        c,
        '\u{2800}' | '\u{3164}' | '\u{115F}' | '\u{1160}' | '\u{FFA0}'
    )
}

/// Un texto de fuera, apto para imprimirlo en una consola: cada carácter de control (también
/// los saltos de línea, los tabuladores y los separadores U+2028 y U+2029) pasa a ser un
/// espacio, para que un nombre no pueda empezar una línea que parezca de ReWALL; también los
/// blancos que no lo son para Unicode, y los cambios de dirección se quitan. No recorta nada: las rutas pueden ser largas.
pub fn display_text(text: &str) -> String {
    text.chars()
        .filter(|&c| !is_bidi(c))
        .map(|c| {
            if c.is_control() || is_separator(c) || is_blank(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Un JSON ya escrito, apto para una consola: DEL, los caracteres de control C1 (U+0080–U+009F,
/// que algunas consolas toman como el principio de una secuencia de escape), los separadores
/// U+2028 y U+2029 y los de dirección van escapados (`\u202e`). `serde_json` ya escapa los de
/// control C0 dentro de las cadenas, y fuera de ellas solo hay saltos de línea y espacios, que
/// se dejan. Se lee igual que el original, porque fuera de las cadenas un JSON solo tiene
/// ASCII.
pub fn json_for_terminal(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if is_bidi(c) || is_separator(c) || ('\u{7F}'..='\u{9F}').contains(&c) {
            for unit in c.encode_utf16(&mut [0u16; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quita_controles_y_cambios_de_direccion() {
        assert_eq!(display_text("a\u{1B}[31mb"), "a [31mb");
        assert_eq!(display_text("abc\u{202E}exe.gpj"), "abcexe.gpj");
        assert_eq!(
            display_text("línea\nnueva\tcon\u{9B}2J"),
            "línea nueva con 2J"
        );
        assert_eq!(display_text("\u{2066}x\u{2069}"), "x");
        assert_eq!(
            display_text("Java(TM) · «sin cambios»"),
            "Java(TM) · «sin cambios»"
        );
    }

    /// Endurecimiento del prompt 14c3 (de la auditoría, `F-c2aef2c916`): algunas consolas de
    /// Windows podrían cortar la línea con U+2028 (separador de línea) y U+2029 (separador de
    /// párrafo), que no son caracteres de control para Rust. Se tratan como si lo fueran.
    #[test]
    fn los_separadores_de_linea_y_parrafo_cuentan_como_control() {
        assert_eq!(display_text("a\u{2028}rewall: b\u{2029}c"), "a rewall: b c");

        let original = "ruta\u{2028}falsa\u{2029}fin";
        let json = serde_json::to_string(&[original]).expect("se escribe");
        let safe = json_for_terminal(&json);
        assert!(!safe.contains('\u{2028}'), "{safe:?}");
        assert!(!safe.contains('\u{2029}'), "{safe:?}");
        assert!(
            safe.contains("\\u2028") && safe.contains("\\u2029"),
            "{safe}"
        );
        let back: Vec<String> = serde_json::from_str(&safe).expect("se lee");
        assert_eq!(back, [original]);
    }

    #[test]
    fn el_json_escapa_c1_y_direccion_y_se_lee_igual() {
        let original = "a\u{9B}b\u{202E}c\u{1B}d · ñ\nfin";
        let json = serde_json::to_string_pretty(&[original]).expect("se escribe");
        let safe = json_for_terminal(&json);
        assert!(!safe.contains('\u{9B}'));
        assert!(!safe.contains('\u{202E}'));
        assert!(!safe.contains('\u{1B}'));
        assert!(safe.contains("\\u202e"));
        assert!(safe.contains("· ñ"));
        assert!(
            safe.contains('\n'),
            "los saltos de línea del formato se quedan"
        );
        let back: Vec<String> = serde_json::from_str(&safe).expect("se lee");
        assert_eq!(back, [original]);
    }
}
