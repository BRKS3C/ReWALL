//! Rutas normales a rutas NT de WFP (`C:\…` → `\device\harddiskvolume2\…`), con
//! `FwpmGetAppIdFromFileName0`: es lo que espera la condición `FWPM_CONDITION_ALE_APP_ID` de un
//! filtro y lo que trae el `appId` de un evento. La contraria está en `paths.rs`.
//!
//! - No necesita administrador ni el servicio BFE: lo resuelve `fwpuclnt.dll` en el propio
//!   proceso, abriendo el archivo. Por eso el archivo tiene que existir.
//! - Abre la ruta, así que solo se le pasan rutas de unidades locales ([`LocalPath`]): con una
//!   de red, el equipo se conectaría a ese servidor.
//! - Y la abre siguiendo enlaces. Por eso antes se abre la ruta entera sin seguirlos
//!   ([`LocalPath::open_no_follow`]): si pasa por uno, no se sabe. Esos handles siguen abiertos
//!   durante la llamada sin compartir el borrado ([`Pin::Hold`]), así que nadie puede cambiar
//!   una carpeta de la ruta por un enlace mientras tanto.
//! - El resultado (`FWP_BYTE_BLOB`, UTF-16 terminado en cero) lo reserva WFP y se libera con
//!   `FwpmFreeMemory0` al soltar [`AppIdBlob`].

use std::path::Path;

use rewall_model::ProbeError;
use windows::Win32::Foundation::WIN32_ERROR;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_BYTE_BLOB, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
};
use windows::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;

use crate::files::{LocalPath, Pin, Want, probe_error};
use crate::{MAX_NT_PATH, short, win32_message};

/// El `FWP_BYTE_BLOB` que devuelve `FwpmGetAppIdFromFileName0`; se libera al soltarlo.
struct AppIdBlob(*mut FWP_BYTE_BLOB);

impl Drop for AppIdBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut memory = self.0.cast::<core::ffi::c_void>();
            // SAFETY: el puntero lo reservó WFP en FwpmGetAppIdFromFileName0 y solo se libera
            // aquí, una vez; FwpmFreeMemory0 lo pone a nulo.
            unsafe { FwpmFreeMemory0(&mut memory) };
        }
    }
}

impl AppIdBlob {
    /// Los bytes del blob, copiados. `None` si está vacío o si su tamaño no es razonable.
    fn bytes(&self) -> Option<Vec<u8>> {
        if self.0.is_null() {
            return None;
        }
        // SAFETY: el puntero no es nulo y apunta al blob que reservó WFP, que vive hasta que se
        // suelte `self`.
        let blob = unsafe { &*self.0 };
        let size = usize::try_from(blob.size).ok()?;
        if blob.data.is_null() || size == 0 || size > (MAX_NT_PATH + 1) * 2 {
            return None;
        }
        // SAFETY: WFP garantiza que `data` apunta a `size` bytes suyos, que viven hasta que se
        // suelte `self`; se copian antes.
        Some(unsafe { std::slice::from_raw_parts(blob.data, size) }.to_vec())
    }
}

/// La ruta NT de un `appId` de WFP: UTF-16 (little-endian) con ceros al final.
fn decode_app_id(bytes: &[u8]) -> Option<String> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let mut units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
    while units.last() == Some(&0) {
        units.pop();
    }
    if units.is_empty() || units.contains(&0) {
        return None;
    }
    String::from_utf16(&units).ok()
}

/// La ruta NT, en minúsculas, de un archivo que existe en una unidad local.
pub(crate) fn dos_to_nt_path(path: &Path) -> Result<String, ProbeError> {
    let what = format!("la ruta NT de {}", short(&path.to_string_lossy()));
    let local = LocalPath::new(path, &what)?;
    let fail = |reason: String| ProbeError {
        what: what.clone(),
        reason,
    };
    // La ruta, sin enlaces y fija mientras `held` siga abierto.
    let held = local
        .open_no_follow(FILE_READ_ATTRIBUTES, Want::Any, Pin::Hold)
        .map_err(|error| probe_error(what.clone(), error))?;
    let mut raw: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    // SAFETY: la ruta termina en cero y vive durante la llamada; `raw` es nuestro y WFP deja en
    // él un blob suyo, que pasa enseguida a `AppIdBlob` para liberarlo.
    let code = unsafe { FwpmGetAppIdFromFileName0(local.as_pcwstr(), &mut raw) };
    let blob = AppIdBlob(raw);
    drop(held);
    if code != 0 {
        return Err(fail(win32_message(WIN32_ERROR(code))));
    }
    blob.bytes()
        .as_deref()
        .and_then(decode_app_id)
        .ok_or_else(|| fail("WFP devolvió un appId vacío o mal formado".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16le(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn el_app_id_se_lee_sin_sus_ceros_finales() {
        let mut bytes = utf16le(r"\device\harddiskvolume2\x.exe");
        bytes.extend([0, 0]);
        assert_eq!(
            decode_app_id(&bytes).as_deref(),
            Some(r"\device\harddiskvolume2\x.exe")
        );
    }

    #[test]
    fn un_app_id_mal_formado_no_se_lee() {
        assert_eq!(decode_app_id(&[]), None);
        assert_eq!(decode_app_id(&[0, 0]), None);
        // Un número impar de bytes no es UTF-16.
        assert_eq!(decode_app_id(&[b'a', 0, b'b']), None);
        // Un cero en medio cortaría la ruta.
        let mut bytes = utf16le("a");
        bytes.extend([0, 0]);
        bytes.extend(utf16le("b"));
        assert_eq!(decode_app_id(&bytes), None);
        // Un sustituto suelto no es UTF-16 válido.
        assert_eq!(decode_app_id(&0xD800u16.to_le_bytes()), None);
    }

    #[test]
    fn una_ruta_de_red_no_se_abre() {
        for path in [r"\\192.0.2.1\recurso\x.exe", r"\\?\UNC\192.0.2.1\r\x.exe"] {
            let err = dos_to_nt_path(Path::new(path)).unwrap_err();
            assert!(err.reason.contains("rutas de red"), "{path}: {err}");
        }
    }
}
