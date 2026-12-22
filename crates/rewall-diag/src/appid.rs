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
//! - WFP compara el *blob* del filtro con ese `appId` **byte a byte** (D14, test de
//!   administrador `wfp_compara_el_app_id_del_filtro_byte_a_byte`): el filtro de
//!   `FwpmGetAppIdFromFileName0` para un programa en una carpeta con `Ñ` no casa nunca, y el que
//!   lleva la `ñ`, sí. Tampoco casa un filtro con mayúsculas ASCII.
//! - El kernel pliega todo el latín (Latin-1 y Extended-A), el griego y el cirílico (test de
//!   administrador `el_kernel_pliega_todo_el_latin_el_griego_y_el_cirilico`).
//!
//! Por eso [`app_id_matches`] calcula cómo escribe el kernel la ruta de la consulta (que puede
//! venir de `dos_to_nt_path`) y la compara tal cual con la del filtro. Solo "depende" si queda
//! una letra que Windows podría plegar y que no está en esos alfabetos (el signo Ohm, la `Ա`).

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
    // Los tests de coste cuentan los bytes recorridos (no hace nada en el programa).
    rewall_model::work::charge(path.len());
    path.chars().map(windows_fold).collect()
}

/// Si está comprobado que el kernel pliega la letra: latín (Latin-1 y Extended-A), griego y
/// cirílico.
fn kernel_fold_is_known(c: char) -> bool {
    matches!(c, '\u{c0}'..='\u{17f}' | '\u{391}'..='\u{3a9}' | '\u{400}'..='\u{42f}')
}

/// Si la ruta de la consulta, como la escribe el kernel, casa byte a byte con la de un filtro
/// (entera o, con `prefix`, como prefijo).
pub(crate) fn app_id_matches(query: &str, filter: &str, prefix: bool) -> Truth {
    let mut query = query.chars();
    let mut result = Truth::Yes;
    for f in filter.chars() {
        let Some(q) = query.next() else {
            return Truth::No;
        };
        let folded = windows_fold(q);
        if folded == q || q.is_ascii() || kernel_fold_is_known(q) {
            if f != folded {
                return Truth::No;
            }
        } else if f == q || f == folded {
            // El kernel escribe una de las dos, y no se sabe cuál.
            result = Truth::Depends;
        } else {
            return Truth::No;
        }
    }
    if !prefix && query.next().is_some() {
        return Truth::No;
    }
    result
}

/// Si la ruta de un filtro no casa con la de la consulta **solo por las mayúsculas**, la primera
/// letra del filtro que lo impide: la que lleva en mayúscula y el kernel escribe en minúscula
/// (`Ñ`, también una ASCII). `None` si casan o si se diferencian en algo más.
///
/// Solo cuentan las letras que está comprobado que el kernel pliega ([`kernel_fold_is_known`]).
/// Con las demás, una minúscula que coincide no basta para decir que es la misma carpeta: la del
/// signo Ohm es la omega, y para NTFS son dos.
pub(crate) fn letter_case_mismatch(query: &str, filter: &str, prefix: bool) -> Option<char> {
    let known = |c: char| c.is_ascii() || kernel_fold_is_known(c);
    let mut query = query.chars();
    let mut mismatch = None;
    for f in filter.chars() {
        let q = query.next()?;
        let kernel = if known(q) { windows_fold(q) } else { q };
        if f == kernel {
            continue;
        }
        if !known(f) || windows_fold(f) != kernel {
            return None;
        }
        mismatch = mismatch.or(Some(f));
    }
    if !prefix && query.next().is_some() {
        return None;
    }
    mismatch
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
