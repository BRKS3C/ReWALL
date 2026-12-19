//! ¿Existe un archivo o una carpeta? Solo en unidades locales.
//!
//! Las rutas llegan de fuera (condiciones de filtros ajenos, el `appId` de un evento) y pueden
//! ser de red. Consultar una haría que el equipo se conectara a ese servidor y se autenticara
//! con su cuenta (desde el servicio, la del equipo: retransmisión NTLM, `PLANS.md`, "Riesgos").
//! Por eso solo se aceptan rutas `X:\…` de una letra de unidad que **no** sea de red
//! (`GetDriveTypeW`, que mira la letra sin abrir nada); con cualquier otra (UNC `\\servidor\…`,
//! `\\?\…`, `\\.\…`, relativas, unidades de red o que no existen) se responde `ProbeError` sin
//! consultarla.
//!
//! Límite conocido: un enlace simbólico de una unidad local que apunte a una ruta de red se
//! seguiría (Windows evalúa los enlaces local → remoto por defecto). Las rutas que se consultan
//! son de `Program Files` o de filtros de WFP, que solo puede crear un administrador.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use rewall_model::ProbeError;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GetLastError};
use windows::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
};
use windows::core::PCWSTR;

use crate::{short, win32_message};

// Tipos de unidad de `GetDriveTypeW` (`WinBase.h`). Están en `Win32_System_WindowsProgramming`
// del crate `windows`, que no se activa solo por esto.
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

/// Sin `\\?\`, la API de archivos no admite rutas de `MAX_PATH` (260) caracteres o más.
const MAX_PATH: usize = 260;

/// La raíz (`C:\` y un cero) de una ruta `X:\…` o `X:/…`; `None` si no es de una letra de
/// unidad.
fn drive_root(path: &[u16]) -> Option<[u16; 4]> {
    let letter = |c: u16| u8::try_from(c).is_ok_and(|b| b.is_ascii_alphabetic());
    match path {
        [d, colon, sep, ..]
            if letter(*d)
                && *colon == u16::from(b':')
                && (*sep == u16::from(b'\\') || *sep == u16::from(b'/')) =>
        {
            Some([*d, u16::from(b':'), u16::from(b'\\'), 0])
        }
        _ => None,
    }
}

/// ¿Existe este archivo o esta carpeta? Solo rutas de unidades locales.
pub(crate) fn file_exists(path: &Path) -> Result<bool, ProbeError> {
    let fail = |reason: String| ProbeError {
        what: format!("si existe {}", short(&path.to_string_lossy())),
        reason,
    };
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    let Some(root) = drive_root(&wide) else {
        return Err(fail(
            "no es una ruta de una unidad local (C:\\…); ReWALL no consulta rutas de red".into(),
        ));
    };
    if wide.contains(&0) {
        return Err(fail("la ruta lleva un carácter nulo".into()));
    }
    if wide.len() >= MAX_PATH {
        return Err(fail("la ruta es demasiado larga".into()));
    }
    // SAFETY: `root` es `X:\` terminado en cero y vive durante la llamada. GetDriveTypeW mira
    // la letra de unidad sin abrir nada en ella.
    match unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } {
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK => {}
        DRIVE_REMOTE => {
            return Err(fail(
                "es una unidad de red; ReWALL no consulta rutas de red".into(),
            ));
        }
        DRIVE_NO_ROOT_DIR => return Err(fail("esa unidad no existe".into())),
        other => return Err(fail(format!("no se sabe qué tipo de unidad es ({other})"))),
    }
    wide.push(0);
    // SAFETY: `wide` termina en cero, no lleva otro cero y vive durante la llamada.
    let attributes = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attributes != INVALID_FILE_ATTRIBUTES {
        return Ok(true);
    }
    // SAFETY: sin parámetros; lee el error de la llamada anterior, del mismo hilo.
    let code = unsafe { GetLastError() };
    if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
        Ok(false)
    } else {
        // Acceso denegado, unidad sin disco…: no se sabe.
        Err(fail(win32_message(code)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(text: &str) -> Option<String> {
        let wide: Vec<u16> = text.encode_utf16().collect();
        drive_root(&wide).map(|r| String::from_utf16_lossy(&r[..3]))
    }

    #[test]
    fn solo_las_rutas_con_letra_de_unidad_tienen_raiz() {
        assert_eq!(root(r"C:\Windows").as_deref(), Some(r"C:\"));
        assert_eq!(root("d:/x").as_deref(), Some(r"d:\"));
        for path in [
            r"\\servidor\recurso\x.exe",
            r"\\?\C:\Windows",
            r"\\?\UNC\servidor\recurso",
            r"\\.\pipe\x",
            "//servidor/recurso",
            r"\device\mup\servidor\x.exe",
            r"Windows\x.exe",
            "C:",
            "C:x.exe",
            "",
            r"Ñ:\x",
            r"1:\x",
        ] {
            assert_eq!(root(path), None, "{path}");
        }
    }

    #[test]
    fn las_rutas_que_no_son_locales_dan_error_sin_consultarlas() {
        for path in [
            r"\\servidor\recurso\x.exe",
            r"\\?\UNC\servidor\recurso\x.exe",
            "//servidor/recurso/x.exe",
            r"relativa\x.exe",
        ] {
            let err = file_exists(Path::new(path)).unwrap_err();
            assert!(err.reason.contains("rutas de red"), "{path}: {err}");
        }
        let err = file_exists(Path::new("C:\\a\0b")).unwrap_err();
        assert!(err.reason.contains("nulo"), "{err}");
        let long = format!(r"C:\{}", "x".repeat(MAX_PATH));
        let err = file_exists(Path::new(&long)).unwrap_err();
        assert!(err.reason.contains("larga"), "{err}");
    }
}
