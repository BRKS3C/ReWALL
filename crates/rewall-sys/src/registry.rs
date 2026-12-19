//! Lectura del registro: "Programas instalados" y las carpetas de programas.
//!
//! Solo lee, con `KEY_READ` y `KEY_QUERY_VALUE`, que los usuarios tienen en esas claves: no
//! necesita administrador. El registro lo escribe cualquier instalador, así que se lee con
//! límites: como mucho [`MAX_SUBKEYS`] entradas por vista, valores de como mucho
//! [`MAX_VALUE_BYTES`] y textos recortados a [`MAX_TEXT_CHARS`] caracteres.
//!
//! `HKEY_CURRENT_USER` es el del usuario que ejecuta ReWALL. Desde el servicio (LocalSystem,
//! fase 2) sería el de la cuenta del sistema, no el del usuario de la sesión.

use std::path::PathBuf;

use rewall_model::{KnownFolder, ProbeError, UninstallEntry};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    ERROR_UNSUPPORTED_TYPE, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_WOW64_32KEY,
    KEY_WOW64_64KEY, REG_SAM_FLAGS, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey,
    RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows::core::{PCWSTR, PWSTR};

use crate::{wide, win32_message};

/// Como mucho se leen estas entradas de cada vista de "Programas instalados".
pub(crate) const MAX_SUBKEYS: usize = 4096;

/// Un valor de texto de más de 64 KiB no es un nombre ni una ruta: se ignora.
const MAX_VALUE_BYTES: u32 = 64 * 1024;

/// Los textos se recortan a estos caracteres.
pub(crate) const MAX_TEXT_CHARS: usize = 1024;

/// Un nombre de clave tiene como mucho 255 caracteres.
const MAX_KEY_NAME: usize = 255;

const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion";

/// Una clave abierta, cerrada al soltarla.
struct RegKey(HKEY);

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: la clave la abrió RegOpenKeyExW, sigue abierta y solo se cierra aquí, una
        // vez. Las claves predefinidas (`HKEY_LOCAL_MACHINE`…) nunca se envuelven.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

impl RegKey {
    /// Abre `path` bajo `parent`. `Ok(None)` si no existe.
    fn open(parent: HKEY, path: &str, access: REG_SAM_FLAGS) -> Result<Option<Self>, WIN32_ERROR> {
        let path = wide(path).ok_or(ERROR_FILE_NOT_FOUND)?;
        let mut key = HKEY::default();
        // SAFETY: `parent` es una clave predefinida o una abierta que vive más que esta
        // llamada, `path` termina en cero y `key` vive durante la llamada.
        let status =
            unsafe { RegOpenKeyExW(parent, PCWSTR(path.as_ptr()), None, access, &mut key) };
        match status {
            ERROR_SUCCESS => Ok(Some(Self(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            other => Err(other),
        }
    }

    /// Nombres de sus subclaves, como mucho `max`.
    fn subkeys(&self, max: usize) -> Result<Vec<String>, WIN32_ERROR> {
        let mut names = Vec::new();
        let mut buf = [0u16; MAX_KEY_NAME + 1];
        let mut index = 0u32;
        while names.len() < max {
            let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: la clave está abierta; `buf` tiene `len` caracteres y vive durante la
            // llamada, igual que `len`. Los demás parámetros opcionales van nulos.
            let status = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            index = index.saturating_add(1);
            match status {
                ERROR_SUCCESS => {
                    let len = usize::try_from(len).unwrap_or(0).min(buf.len());
                    names.push(String::from_utf16_lossy(&buf[..len]));
                }
                // Un nombre más largo de lo que permite el registro: se salta.
                ERROR_MORE_DATA => {}
                ERROR_NO_MORE_ITEMS => break,
                other => return Err(other),
            }
            if index == u32::MAX {
                break;
            }
        }
        Ok(names)
    }

    /// Un valor de texto (`REG_SZ` o `REG_EXPAND_SZ`, sin expandir), recortado a
    /// [`MAX_TEXT_CHARS`]. `Ok(None)` si no existe, es de otro tipo o es demasiado grande.
    fn string(&self, value: &str) -> Result<Option<String>, WIN32_ERROR> {
        let Some(value) = wide(value) else {
            return Ok(None);
        };
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut size = 0u32;
        // SAFETY: la clave está abierta, `value` termina en cero y `size` vive durante la
        // llamada; sin buffer, solo pide el tamaño.
        let status = unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                PCWSTR(value.as_ptr()),
                flags,
                None,
                None,
                Some(&mut size),
            )
        };
        match status {
            ERROR_SUCCESS => {}
            // No existe o es de otro tipo (`ERROR_UNSUPPORTED_TYPE`): no hay texto.
            ERROR_FILE_NOT_FOUND | ERROR_UNSUPPORTED_TYPE => return Ok(None),
            other => return Err(other),
        }
        if size == 0 || size > MAX_VALUE_BYTES {
            return Ok(None);
        }
        let mut buf = vec![0u16; usize::try_from(size).unwrap_or(0).div_ceil(2)];
        let mut size = u32::try_from(buf.len() * 2).unwrap_or(0);
        // SAFETY: igual que antes, con `buf`, de `size` bytes, que vive durante la llamada.
        let status = unsafe {
            RegGetValueW(
                self.0,
                PCWSTR::null(),
                PCWSTR(value.as_ptr()),
                flags,
                None,
                Some(buf.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        match status {
            ERROR_SUCCESS => {}
            // Cambió entre las dos llamadas o ya no es un texto: se ignora.
            ERROR_FILE_NOT_FOUND | ERROR_MORE_DATA | ERROR_UNSUPPORTED_TYPE => return Ok(None),
            other => return Err(other),
        }
        let chars = (usize::try_from(size).unwrap_or(0) / 2).min(buf.len());
        let text = &buf[..chars];
        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        let text = String::from_utf16_lossy(&text[..end]);
        Ok(Some(text.chars().take(MAX_TEXT_CHARS).collect()))
    }

    /// Un valor de texto, o `None` si no se puede leer por lo que sea.
    fn string_or_none(&self, value: &str) -> Option<String> {
        self.string(value)
            .ok()
            .flatten()
            .filter(|s| !s.trim().is_empty())
    }
}

/// Programas instalados, de la máquina (64 y 32 bits) y del usuario.
pub(crate) fn uninstall_entries() -> Result<Vec<UninstallEntry>, ProbeError> {
    let views = [
        (HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, "HKLM, 64 bits"),
        (HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, "HKLM, 32 bits"),
        (HKEY_CURRENT_USER, REG_SAM_FLAGS::default(), "HKCU"),
    ];
    let fail = |label: &str, code: WIN32_ERROR| ProbeError {
        what: "los programas instalados".into(),
        reason: format!("{label}: {}", win32_message(code)),
    };
    let mut entries = Vec::new();
    for (root, view, label) in views {
        let Some(list) =
            RegKey::open(root, UNINSTALL_KEY, KEY_READ | view).map_err(|code| fail(label, code))?
        else {
            continue;
        };
        for key_name in list
            .subkeys(MAX_SUBKEYS)
            .map_err(|code| fail(label, code))?
        {
            // Una entrada que no se puede abrir (permisos, se borró ahora) se salta.
            let Ok(Some(entry)) = RegKey::open(list.0, &key_name, KEY_QUERY_VALUE | view) else {
                continue;
            };
            // Sin `DisplayName` no sale en "Programas y características".
            let Some(display_name) = entry.string_or_none("DisplayName") else {
                continue;
            };
            entries.push(UninstallEntry {
                key_name,
                display_name,
                publisher: entry.string_or_none("Publisher"),
                display_version: entry.string_or_none("DisplayVersion"),
                install_location: entry.string_or_none("InstallLocation"),
                uninstall_string: entry.string_or_none("UninstallString"),
            });
        }
    }
    Ok(entries)
}

/// La carpeta de programas, de `HKLM\…\CurrentVersion` (`ProgramFilesDir`), que es de donde
/// sale la variable `%ProgramFiles%`. Se lee la vista de 64 bits: en la de 32, Windows
/// devuelve la de x86 también como `ProgramFilesDir`.
pub(crate) fn program_files(folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
    let value = match folder {
        KnownFolder::ProgramFiles => "ProgramFilesDir",
        KnownFolder::ProgramFilesX86 => "ProgramFilesDir (x86)",
    };
    let fail = |code: WIN32_ERROR| ProbeError {
        what: format!("la carpeta {}", folder.env_name()),
        reason: win32_message(code),
    };
    let Some(key) = RegKey::open(
        HKEY_LOCAL_MACHINE,
        CURRENT_VERSION_KEY,
        KEY_QUERY_VALUE | KEY_WOW64_64KEY,
    )
    .map_err(fail)?
    else {
        return Ok(None);
    };
    Ok(key
        .string(value)
        .map_err(fail)?
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from))
}
