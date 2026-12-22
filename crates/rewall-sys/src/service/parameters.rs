//! Lo que un servicio apunta en su propia clave del registro, en `Parameters`, que es su sitio en Windows.
//! Sigue ahí aunque se reinicie el PC, solo lo pueden cambiar SYSTEM y los administradores, y Windows lo
//! borra con el servicio.

use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, ERROR_UNSUPPORTED_TYPE, WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_CREATE_SUB_KEY, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD,
    REG_SAM_FLAGS, RRF_RT_REG_DWORD, RegCloseKey, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW,
};
use windows::core::{PCWSTR, w};

use rewall_model::ProbeReason;

use super::error::ServiceError;
use crate::{services, wide, win32_error};

const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";
const PARAMETERS: PCWSTR = w!("Parameters");

/// La clave de un servicio, cerrada al soltarla.
struct ServiceKey(HKEY);

impl Drop for ServiceKey {
    fn drop(&mut self) {
        // SAFETY: la abrió `open`, sigue abierta y solo se cierra aquí, una vez.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn registry(code: WIN32_ERROR) -> ServiceError {
    ProbeReason::Windows(win32_error(code)).into()
}

/// `None` si no hay un servicio con ese nombre.
fn open(service: &str, access: REG_SAM_FLAGS) -> Result<Option<ServiceKey>, ServiceError> {
    // Sin `\\` ni `/`: no se puede salir de `Services`.
    services::wide_name(service)?;
    let path = wide(&format!(r"{SERVICES}\{service}")).ok_or(ProbeReason::BadServiceName)?;
    let mut key = HKEY::default();
    // SAFETY: una clave predefinida, un texto terminado en cero y una salida válida.
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(path.as_ptr()),
            None,
            access,
            &mut key,
        )
    };
    match code {
        ERROR_SUCCESS => Ok(Some(ServiceKey(key))),
        ERROR_FILE_NOT_FOUND => Ok(None),
        other => Err(registry(other)),
    }
}

/// Un número que apuntó el servicio con [`set_parameter`]. `None` si no hay ninguno o es de otro tipo.
pub fn parameter(service: &str, name: &str) -> Result<Option<u32>, ServiceError> {
    let Some(key) = open(service, KEY_QUERY_VALUE)? else {
        return Ok(None);
    };
    let name = wide(name).ok_or(ProbeReason::NulInPath)?;
    let mut value = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: clave abierta y textos terminados en cero. Solo se admite un REG_DWORD, que cabe en `value`,
    // y `size` dice cuánto mide.
    let code = unsafe {
        RegGetValueW(
            key.0,
            PARAMETERS,
            PCWSTR(name.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    match code {
        ERROR_SUCCESS => Ok(Some(value)),
        ERROR_FILE_NOT_FOUND | ERROR_UNSUPPORTED_TYPE => Ok(None),
        other => Err(registry(other)),
    }
}

/// Apunta un número en la clave del servicio. Falla si no existe: no deja una clave suelta.
pub fn set_parameter(service: &str, name: &str, value: u32) -> Result<(), ServiceError> {
    let key = open(service, KEY_CREATE_SUB_KEY | KEY_SET_VALUE)?
        .ok_or_else(|| registry(ERROR_FILE_NOT_FOUND))?;
    let name = wide(name).ok_or(ProbeReason::NulInPath)?;
    // SAFETY: clave abierta y textos terminados en cero. El dato es `value`, vivo durante la llamada, y
    // mide lo que un REG_DWORD.
    let code = unsafe {
        RegSetKeyValueW(
            key.0,
            PARAMETERS,
            PCWSTR(name.as_ptr()),
            REG_DWORD.0,
            Some((&raw const value).cast()),
            size_of::<u32>() as u32,
        )
    };
    match code {
        ERROR_SUCCESS => Ok(()),
        other => Err(registry(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Escribir exige administrador: la ida y vuelta está en `tests/admin/servicio.rs`.
    #[test]
    fn solo_en_la_clave_de_un_servicio_que_existe() {
        let missing = "ReWALL-test-no-existe";
        assert_eq!(parameter(missing, "x"), Ok(None));
        assert!(set_parameter(missing, "x", 1).is_err());
        assert_eq!(parameter(missing, "x"), Ok(None), "no se ha creado");
        for name in [r"BFE\Parameters", "BFE/x", "", "a\0b"] {
            let bad = Err(ServiceError::Other(ProbeReason::BadServiceName));
            assert_eq!(parameter(name, "x"), bad, "{name:?}");
            assert!(set_parameter(name, "x", 1).is_err(), "{name:?}");
        }
        // `BFE` está en cualquier Windows, y no lleva nada de ReWALL.
        assert_eq!(parameter("BFE", "ReWALL-test"), Ok(None));
    }
}
