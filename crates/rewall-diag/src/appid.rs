//! La ruta de un programa en WFP (`ALE_APP_ID`): cuándo es la misma y cuándo casa con la de un
//! filtro (auditoría de la fase 1, X-e45e7450ad).
//!
//! Lo comprobado en Windows 11 (`SKILLS.md`, "Rutas NT a rutas normales", y el test de
//! administrador `el_app_id_del_kernel_pliega_las_letras_con_su_propia_tabla`):
//! - `FwpmGetAppIdFromFileName0`, con el que se crean los filtros de programa, y
//!   `LiveProbe::dos_to_nt_path` solo pasan a minúsculas las letras ASCII: la `Ñ` se queda.
//! - El kernel, en el `appId` de sus eventos, pasa a minúsculas también otras letras, con su
//!   propia tabla: `Ñ` → `ñ`, pero el signo Kelvin (U+212A) se queda, aunque su minúscula
//!   Unicode sea `k`.
//! - Sin comprobar: si WFP compara el *blob* del filtro con el `appId` byte a byte o sin
//!   distinguir mayúsculas.
//!
//! Por eso [`app_id_matches`] solo responde "sí" o "no" cuando eso da igual:
//! - Las mayúsculas ASCII no cuentan: las dos formas las pasan a minúsculas.
//! - Si casan, pero con letras que el kernel podría escribir de otra forma ([`windows_fold`]),
//!   depende.
//! - Si solo casan con esas letras plegadas, también depende.
//! - Si no casan ni así, no: lo que Windows no pliega (el signo Kelvin) cuenta tal cual, y un
//!   programa en `\u{212A}eepass` no es el de `keepass`.

use crate::query::Truth;

/// La letra como podría escribirla el kernel en el `appId`: las ASCII, en minúsculas; las demás,
/// su minúscula Unicode si es una sola letra que no es ASCII, y si no, tal cual (el signo
/// Kelvin, cuya minúscula es la `k`, y la `İ`, que da dos letras).
///
/// Es lo más que puede hacer el kernel: cada letra de su `appId` es la de la ruta o la que da
/// esta función (lo comprueba el test de administrador con letras de varios alfabetos). Si
/// dos rutas no casan ni así, WFP no las puede casar.
pub fn windows_fold(c: char) -> char {
    if c.is_ascii() {
        return c.to_ascii_lowercase();
    }
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(l), None) if !l.is_ascii() => l,
        _ => c,
    }
}

/// La ruta con cada letra en su [`windows_fold`], para saber si dos rutas NT pueden ser del
/// mismo programa: la que da `dos_to_nt_path` (`Ñ`) y la del kernel (`ñ`) tienen la misma clave
/// (en NTFS son la misma carpeta), y la del signo Kelvin y la de la `k`, no.
pub fn app_id_key(path: &str) -> String {
    path.chars().map(windows_fold).collect()
}

/// Si la ruta de la consulta casa con la de un filtro (entera o, con `prefix`, como prefijo).
pub(crate) fn app_id_matches(query: &str, filter: &str, prefix: bool) -> Truth {
    let same = |q: &str, f: &str| if prefix { q.starts_with(f) } else { q == f };
    let (q, f) = (query.to_ascii_lowercase(), filter.to_ascii_lowercase());
    if same(&q, &f) {
        // Las letras que casan las escribiría igual el kernel si ninguna se pliega.
        if app_id_key(&f) == f {
            Truth::Yes
        } else {
            Truth::Depends
        }
    } else if same(&app_id_key(&q), &app_id_key(&f)) {
        Truth::Depends
    } else {
        Truth::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn el_pliegue_de_windows_no_convierte_en_ascii_lo_que_no_lo_es() {
        assert_eq!(windows_fold('A'), 'a');
        assert_eq!(windows_fold('\u{d1}'), '\u{f1}');
        assert_eq!(windows_fold('\u{3a9}'), '\u{3c9}');
        assert_eq!(windows_fold('\u{f1}'), '\u{f1}');
        // El signo Kelvin y la İ turca se quedan.
        assert_eq!(windows_fold('\u{212a}'), '\u{212a}');
        assert_eq!(windows_fold('\u{130}'), '\u{130}');
        assert_eq!(windows_fold('\\'), '\\');
        assert_eq!(
            app_id_key(r"\Device\Carpeta ÑANDÚ\X.exe"),
            r"\device\carpeta ñandú\x.exe"
        );
    }
}
