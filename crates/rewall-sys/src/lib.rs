//! Envoltorio de la API de Windows: el único crate de ReWALL con `unsafe`.
//!
//! De momento tiene [`LiveProbe`], el [`SystemProbe`](rewall_model::SystemProbe) real (prompt
//! 09): servicios, si existe un archivo, "Programas instalados", las carpetas de programas y las
//! rutas NT a rutas normales. Llegarán las mayúsculas reales de las rutas, la conversión normal
//! → NT, la versión y la firma de los archivos (prompt 10), la lectura de WFP (11) y los eventos
//! de red (12). Reglas (`CLAUDE.md`, "Convenciones"):
//!
//! - Cada bloque `unsafe` lleva un comentario `// SAFETY:` que explica por qué es correcto.
//! - Los handles y la memoria de Windows se liberan con `Drop`, nunca a mano.
//! - Hacia fuera solo se exponen tipos seguros de `rewall-model`.
//! - **Nunca se toca la red** (contrato de `SystemProbe`): una ruta que no es de una unidad
//!   local no se consulta.
//!
//! Ninguna consulta de este crate necesita administrador.

mod files;
mod live;
mod paths;
mod registry;
mod services;

pub use live::LiveProbe;

use windows::Win32::Foundation::WIN32_ERROR;

/// Texto en UTF-16 terminado en cero, para la API de Windows. `None` si lleva un cero dentro,
/// porque Windows lo cortaría ahí y consultaría otra cosa.
fn wide(text: &str) -> Option<Vec<u16>> {
    if text.contains('\0') {
        return None;
    }
    Some(text.encode_utf16().chain(Some(0)).collect())
}

/// Mensaje de un código de error de Win32, con su número.
fn win32_message(code: WIN32_ERROR) -> String {
    let message = code.to_hresult().message();
    let message = message.trim();
    if message.is_empty() {
        format!("error {}", code.0)
    } else {
        format!("{message} (error {})", code.0)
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
    fn short_recorta_los_textos_largos() {
        assert_eq!(short("corto"), "corto");
        let long = short(&"x".repeat(500));
        assert_eq!(long.chars().count(), 80);
        assert!(long.ends_with('…'));
    }
}
