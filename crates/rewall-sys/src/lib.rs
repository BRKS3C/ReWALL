//! Envoltorio de la API de Windows: el único crate de ReWALL con `unsafe`.
//!
//! De momento tiene [`LiveProbe`], el [`SystemProbe`](rewall_model::SystemProbe) real: servicios,
//! si existe un archivo, "Programas instalados", las carpetas de programas y las rutas NT a
//! rutas normales (prompt 09); las mayúsculas reales de esas rutas, la conversión normal → NT y
//! la identidad de un programa: versión y firma (prompt 10). Y [`wfp`]: el estado de WFP en vivo,
//! de solo lectura (prompt 11), con los eventos de red (12). Para la CLI (13): "App Paths"
//! ([`LiveProbe::app_paths`]) y el aviso de Ctrl+C ([`console::CtrlC`]). Y [`read_local_file`]:
//! la copia de `--state`, leída con las mismas reglas que lo demás (prompt 14c4). Y [`ui_lang`]:
//! el idioma del usuario (18). Y [`pipe`]: el named pipe del servicio, con la comprobación de quién
//! está al otro lado (22). Y [`service`]: ser el servicio de Windows, y crearlo y quitarlo (24). Y
//! [`PrivateFolder`]: una carpeta de `%ProgramData%` en la que solo entran SYSTEM y los administradores (26). Reglas (`CLAUDE.md`, "Convenciones"):
//!
//! - Cada bloque `unsafe` lleva un comentario `// SAFETY:` que explica por qué es correcto.
//! - Los handles y la memoria de Windows se liberan con `Drop`, nunca a mano.
//! - Hacia fuera solo se exponen tipos seguros de `rewall-model`.
//! - **Nunca se toca la red** (contrato de `SystemProbe`): una ruta que no es de una unidad
//!   local no se consulta.
//!
//! Ninguna consulta de [`LiveProbe`] necesita administrador; leer WFP ([`wfp`]) sí.

mod appid;
pub mod console;
mod dll;
mod files;
mod handle;
mod identity;
mod lang;
mod live;
mod paths;
mod pe;
pub mod pipe;
mod private_folder;
mod profile_folder;
mod registry;
mod security;
pub mod service;
mod services;
mod sid;
mod signature;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
mod token;
#[cfg(feature = "ui")]
pub mod ui;
pub mod ui_setup;
mod version;
pub mod wfp;

pub use dll::restrict_dll_search;
pub use files::read_local_file;
pub use lang::ui_lang;
pub use live::LiveProbe;
pub use private_folder::{FolderOwner, HeldFolder, PrivateFolder, folder_owner, program_data};
pub use profile_folder::ProfileFolder;

use rewall_model::{WindowsCode, WindowsError};
use windows::Win32::Foundation::WIN32_ERROR;

/// Una ruta NT no puede pasar de 32 767 caracteres (`UNICODE_STRING`).
const MAX_NT_PATH: usize = 32_767;

/// Lo más largo que puede ser un texto de un archivo (recurso de versión, firmante) al
/// mostrarlo.
const MAX_FILE_TEXT: usize = 256;

/// Un texto que viene de un archivo (lo pone quien lo compiló o lo firmó), listo para
/// mostrarlo: sin caracteres de control (que podrían mover el cursor o cambiar los colores de
/// una consola) ni de dirección del texto (que podrían darle la vuelta a lo que se lee),
/// espacios seguidos reducidos a uno y como mucho [`MAX_FILE_TEXT`] caracteres. `None` si queda
/// vacío.
fn clean_text(text: &str) -> Option<String> {
    let is_bidi = |c: char| {
        matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    };
    let mut out: Vec<char> = Vec::new();
    let mut pending_space = false;
    for c in text.chars() {
        if is_bidi(c) {
            continue;
        }
        if c.is_control() || c.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(c);
        if out.len() > MAX_FILE_TEXT {
            break;
        }
    }
    if out.len() > MAX_FILE_TEXT {
        out.truncate(MAX_FILE_TEXT - 1);
        while out.last() == Some(&' ') {
            out.pop();
        }
        out.push('…');
    }
    (!out.is_empty()).then(|| out.into_iter().collect())
}

/// Texto en UTF-16 terminado en cero, para la API de Windows. `None` si lleva un cero dentro,
/// porque Windows lo cortaría ahí y consultaría otra cosa.
fn wide(text: &str) -> Option<Vec<u16>> {
    if text.contains('\0') {
        return None;
    }
    Some(text.encode_utf16().chain(Some(0)).collect())
}

/// Un código de error de Win32, con el mensaje que le da Windows.
fn win32_error(code: WIN32_ERROR) -> WindowsError {
    WindowsError {
        code: WindowsCode::Win32(code.0),
        message: code.to_hresult().message().trim().to_owned(),
    }
}

/// Un texto de fuera, recortado para citarlo en un mensaje de error.
fn short(text: &str) -> String {
    const MAX: usize = 80;
    if text.chars().count() > MAX {
        let cut: String = text.chars().take(MAX - 1).collect();
        format!("{cut}…")
    } else {
        text.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_termina_en_cero_y_rechaza_ceros_dentro() {
        assert_eq!(wide("ab"), Some(vec![u16::from(b'a'), u16::from(b'b'), 0]));
        assert_eq!(wide("a\0b"), None);
    }

    #[test]
    fn clean_text_quita_controles_y_cambios_de_direccion() {
        assert_eq!(
            clean_text("  Java(TM)\tPlatform  ").as_deref(),
            Some("Java(TM) Platform")
        );
        // Una secuencia de escape de consola (ESC [ 31 m) pierde el ESC y no colorea nada.
        assert_eq!(clean_text("a\u{1B}[31mb").as_deref(), Some("a [31mb"));
        assert_eq!(clean_text("línea\r\nnueva").as_deref(), Some("línea nueva"));
        // U+202E (RLO) daría la vuelta al texto que sigue.
        assert_eq!(
            clean_text("abc\u{202E}exe.gpj").as_deref(),
            Some("abcexe.gpj")
        );
        assert_eq!(clean_text(" \u{0}\t "), None);
        assert_eq!(clean_text(""), None);
    }

    #[test]
    fn clean_text_limita_la_longitud() {
        let long = clean_text(&"x".repeat(10_000)).unwrap();
        assert_eq!(long.chars().count(), MAX_FILE_TEXT);
        assert!(long.ends_with('…'));
        let exact = clean_text(&"y".repeat(MAX_FILE_TEXT - 1)).unwrap();
        assert_eq!(exact.chars().count(), MAX_FILE_TEXT - 1);
        assert!(!exact.ends_with('…'));
        let spaced = clean_text(&"ab ".repeat(1000)).unwrap();
        assert!(spaced.chars().count() <= MAX_FILE_TEXT);
    }

    #[test]
    fn short_recorta_los_textos_largos() {
        assert_eq!(short("corto"), "corto");
        let long = short(&"x".repeat(500));
        assert_eq!(long.chars().count(), 80);
        assert!(long.ends_with('…'));
    }
}
