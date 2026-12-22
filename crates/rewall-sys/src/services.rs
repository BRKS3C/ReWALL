//! Estado de un servicio de Windows (portado de `services.rs` del prototipo `wfp-read`, con el
//! estado "en marcha" y la validación del nombre).
//!
//! BFE solo aplica los objetos persistentes de un proveedor con `serviceName` si ese servicio
//! arranca solo (`SKILLS.md`, "Persistentes, de arranque, estáticos y dinámicos"), y que el
//! servicio ya no exista es una pista fuerte de que su dueño se desinstaló. No necesita
//! administrador: `SC_MANAGER_CONNECT`, `SERVICE_QUERY_CONFIG` y `SERVICE_QUERY_STATUS` se
//! conceden a los usuarios autenticados en casi todos los servicios. Si uno no los concede, la
//! respuesta es `ProbeError` ("no se sabe"), no "no existe".
//!
//! El servicio de ReWALL se crea, se quita y se ejecuta en `service/`.

use std::mem::size_of;

use rewall_model::{ProbeError, ProbeReason, ProbeSubject, ServiceState, StartType};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_DOES_NOT_EXIST};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    QueryServiceStatusEx, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
};
use windows::core::PCWSTR;

use crate::{short, wide};

/// Un nombre de servicio tiene como mucho 256 caracteres y no lleva `/` ni `\` (documentación
/// de `CreateServiceW`). El nombre llega de fuera (el `serviceName` de un proveedor de WFP).
const MAX_SERVICE_NAME: usize = 256;

/// `QueryServiceConfigW` pide como mucho 8 KiB (su documentación); si pide más, algo va mal.
const MAX_CONFIG_BYTES: usize = 64 * 1024;

/// Handle del administrador de servicios o de un servicio, cerrado al soltarlo.
pub(crate) struct ScHandle(SC_HANDLE);

impl ScHandle {
    /// # Safety
    /// `handle` lo acaba de abrir el administrador de servicios y nadie más lo cierra.
    pub(crate) unsafe fn new(handle: SC_HANDLE) -> Self {
        Self(handle)
    }

    /// Para pasárselo a Windows. Vale mientras viva `self`.
    pub(crate) fn raw(&self) -> SC_HANDLE {
        self.0
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: el handle lo abrió OpenSCManagerW u OpenServiceW, sigue abierto y solo se
        // cierra aquí, una vez.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// El nombre corto de un servicio, terminado en cero, si lo puede ser.
pub(crate) fn wide_name(name: &str) -> Result<Vec<u16>, ProbeReason> {
    let valid = !name.trim().is_empty()
        && name.chars().count() <= MAX_SERVICE_NAME
        && !name.contains(['/', '\\']);
    wide(name)
        .filter(|_| valid)
        .ok_or(ProbeReason::BadServiceName)
}

/// Abre el administrador de servicios de este equipo.
pub(crate) fn manager(access: u32) -> windows::core::Result<ScHandle> {
    // SAFETY: equipo local y base de datos por defecto (dos punteros nulos).
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }.map(ScHandle)
}

/// Abre el servicio con ese nombre corto. `None` si no existe.
pub(crate) fn open(name: &str, access: u32) -> Result<Option<ScHandle>, ProbeReason> {
    let wide_name = wide_name(name)?;
    let manager =
        manager(SC_MANAGER_CONNECT).map_err(|e| ProbeReason::windows_message(e.message()))?;
    // SAFETY: `manager` está abierto y `wide_name` termina en cero y vive durante la llamada.
    match unsafe { OpenServiceW(manager.0, PCWSTR(wide_name.as_ptr()), access) } {
        Ok(handle) => Ok(Some(ScHandle(handle))),
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => Ok(None),
        Err(e) => Err(ProbeReason::windows_message(e.message())),
    }
}

/// El error de no poder consultar el servicio `name`.
fn service_error(name: &str, reason: ProbeReason) -> ProbeError {
    ProbeError {
        what: ProbeSubject::Service { name: short(name) },
        reason,
    }
}

/// Estado del servicio con ese nombre corto.
pub(crate) fn service_state(name: &str) -> Result<ServiceState, ProbeError> {
    let fail = |reason| service_error(name, reason);
    let access = SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS;
    let Some(service) = open(name, access).map_err(fail)? else {
        return Ok(ServiceState::Missing);
    };
    Ok(ServiceState::Present {
        start_type: StartType::from_raw(start_type(&service).map_err(fail)?),
        running: running(&service).map_err(fail)?,
    })
}

/// El proceso del servicio con ese nombre corto. `None` si no existe o no está en marcha.
pub(crate) fn service_process(name: &str) -> Result<Option<u32>, ProbeError> {
    let fail = |reason| service_error(name, reason);
    let Some(service) = open(name, SERVICE_QUERY_STATUS).map_err(fail)? else {
        return Ok(None);
    };
    let status = status(&service).map_err(|e| fail(ProbeReason::windows_message(e.message())))?;
    Ok((status.dwProcessId != 0).then_some(status.dwProcessId))
}

/// El estado del servicio, abierto con `SERVICE_QUERY_STATUS`.
pub(crate) fn status(service: &ScHandle) -> windows::core::Result<SERVICE_STATUS_PROCESS> {
    let mut bytes = [0u8; size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0u32;
    // SAFETY: el servicio está abierto; el crate pasa el puntero y la longitud de `bytes`, que es
    // nuestro y del tamaño de la estructura que pide ese nivel.
    unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            Some(&mut bytes),
            &mut needed,
        )
    }?;
    // SAFETY: Windows acaba de escribir ahí un SERVICE_STATUS_PROCESS, que son solo números; se lee
    // sin suponer que `bytes` tenga su alineación.
    Ok(unsafe {
        bytes
            .as_ptr()
            .cast::<SERVICE_STATUS_PROCESS>()
            .read_unaligned()
    })
}

/// La configuración de un servicio, con los textos a los que apunta en la misma memoria.
struct Config {
    /// Un QUERY_SERVICE_CONFIGW al principio; detrás, sus textos.
    buffer: Vec<u64>,
}

impl Config {
    fn get(&self) -> &QUERY_SERVICE_CONFIGW {
        // SAFETY: `config` reserva al menos el tamaño de la estructura, alineado a 8, y Windows la
        // rellenó al principio; vive tanto como `self`.
        unsafe { &*self.buffer.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() }
    }
}

/// Tipo de arranque (`SERVICE_*_START`).
fn start_type(service: &ScHandle) -> Result<u32, ProbeReason> {
    Ok(config(service)?.get().dwStartType.0)
}

/// La orden que ejecuta Windows para arrancarlo, tal como está configurada.
pub(crate) fn command(service: &ScHandle) -> Result<String, ProbeReason> {
    let config = config(service)?;
    let text = config.get().lpBinaryPathName;
    if text.is_null() {
        return Ok(String::new());
    }
    // SAFETY: no es nulo, así que apunta a un texto terminado en cero que Windows dejó dentro de
    // `config`, aún vivo.
    Ok(String::from_utf16_lossy(unsafe { text.as_wide() }))
}

/// La configuración del servicio, abierto con `SERVICE_QUERY_CONFIG`.
fn config(service: &ScHandle) -> Result<Config, ProbeReason> {
    let mut needed = 0u32;
    // SAFETY: sin buffer (puntero nulo y tamaño 0), solo para que diga en `needed` cuánto hace
    // falta; `needed` vive durante la llamada.
    match unsafe { QueryServiceConfigW(service.0, None, 0, &mut needed) } {
        Err(e) if e.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {}
        Err(e) => return Err(ProbeReason::windows_message(e.message())),
        Ok(()) => return Err(ProbeReason::ServiceConfigSizeMissing),
    }
    let bytes = usize::try_from(needed).unwrap_or(usize::MAX);
    if bytes == 0 || bytes > MAX_CONFIG_BYTES {
        return Err(ProbeReason::ServiceConfigSizeUnexpected { bytes: needed });
    }
    // Buffer de u64 para que QUERY_SERVICE_CONFIGW quede alineada, y nunca menor que ella.
    let bytes = bytes.max(size_of::<QUERY_SERVICE_CONFIGW>());
    let mut buf = vec![0u64; bytes.div_ceil(8)];
    let config = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `buf` tiene al menos `needed` bytes (y al menos el tamaño de la estructura),
    // alineados a 8, y vive durante la llamada; se le pasa el tamaño que pidió Windows.
    unsafe { QueryServiceConfigW(service.0, Some(config), needed, &mut needed) }
        .map_err(|e| ProbeReason::windows_message(e.message()))?;
    Ok(Config { buffer: buf })
}

/// `true` si el servicio está en marcha (`SERVICE_RUNNING`).
fn running(service: &ScHandle) -> Result<bool, ProbeReason> {
    let status = status(service).map_err(|e| ProbeReason::windows_message(e.message()))?;
    Ok(status.dwCurrentState == SERVICE_RUNNING)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn un_nombre_no_valido_da_error_sin_consultarlo() {
        for name in ["", "   ", "a/b", r"a\b", "a\0b"] {
            let err = service_state(name).unwrap_err();
            assert!(
                err.reason.to_string().contains("no es un nombre"),
                "{name:?}: {err}"
            );
        }
        let long = "s".repeat(MAX_SERVICE_NAME + 1);
        let err = service_state(&long).unwrap_err();
        // El mensaje cita el nombre recortado.
        let what = err.what.text(rewall_model::Lang::Es);
        assert!(what.chars().count() < 100, "{what}");
    }
}
