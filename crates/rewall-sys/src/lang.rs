//! El idioma de la interfaz de Windows del usuario, para elegir el de los textos (R42).
//!
//! Es el de la cuenta que ejecuta el programa: lo pregunta quien enseña el texto (la CLI, la
//! bandeja o la ventana). El servicio no, porque es LocalSystem y daría el del sistema.

use rewall_model::Lang;
use windows::Win32::Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};
use windows::core::PWSTR;

/// Lo más larga que puede ser la lista de idiomas, en caracteres. Una de verdad tiene unas decenas.
const MAX_LIST: u32 = 4096;

/// Español si el primero de los idiomas preferidos del usuario para la interfaz de Windows es
/// español, de cualquier región; si no, o si no se puede saber, inglés.
pub fn ui_lang() -> Lang {
    Lang::from_preferred(split_list(&preferred_languages().unwrap_or_default()))
}

/// La lista de idiomas preferidos, como la da Windows: nombres (`es-ES`) terminados en cero, el
/// preferido delante, y otro cero al final.
fn preferred_languages() -> Option<Vec<u16>> {
    let (mut count, mut len) = (0u32, 0u32);
    // SAFETY: sin buffer (None) y con longitud 0, solo para que diga en `len` cuánto hace falta;
    // `count` y `len` son nuestros y viven durante la llamada.
    unsafe { GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, None, &mut len) }.ok()?;
    if len == 0 || len > MAX_LIST {
        return None;
    }
    let mut list = vec![0u16; usize::try_from(len).ok()?];
    // SAFETY: `list` es nuestro, vive durante la llamada y mide `len` caracteres: Windows escribe
    // como mucho eso y, si la lista ha crecido entre las dos llamadas, falla sin escribir de más.
    unsafe {
        GetUserPreferredUILanguages(
            MUI_LANGUAGE_NAME,
            &mut count,
            Some(PWSTR(list.as_mut_ptr())),
            &mut len,
        )
    }
    .ok()?;
    Some(list)
}

/// Los nombres de una lista separada por ceros; acaba en el primero vacío.
fn split_list(list: &[u16]) -> Vec<String> {
    list.split(|&c| c == 0)
        .take_while(|name| !name.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(text: &str) -> Vec<String> {
        split_list(&text.encode_utf16().collect::<Vec<_>>())
    }

    #[test]
    fn la_lista_se_parte_por_los_ceros_y_acaba_en_el_doble() {
        assert_eq!(list("es-ES\0en-US\0\0"), ["es-ES", "en-US"]);
        assert_eq!(list("en-US\0\0basura\0"), ["en-US"]);
        assert_eq!(list("es-ES"), ["es-ES"]);
        assert!(list("\0\0").is_empty());
        assert!(list("").is_empty());
    }

    #[test]
    fn windows_da_al_menos_un_idioma_con_forma_de_etiqueta() {
        let languages = split_list(&preferred_languages().expect("Windows da la lista"));
        assert!(!languages.is_empty());
        for name in &languages {
            assert!(
                name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
                "{languages:?}"
            );
        }
        assert_eq!(ui_lang(), Lang::from_preferred(&languages));
    }

    #[test]
    fn este_pc_tiene_windows_en_espanol() {
        assert_eq!(ui_lang(), Lang::Es);
    }
}
