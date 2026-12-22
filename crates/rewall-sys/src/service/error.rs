//! Por qué no se pudo ejecutar, crear, arrancar, parar o quitar el servicio.

use std::fmt;

use rewall_model::{Lang, ProbeReason, WindowsError, tr};
use windows::Win32::Foundation::{
    ERROR_DUPLICATE_SERVICE_NAME, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_MARKED_FOR_DELETE, WIN32_ERROR,
};

use crate::files::windows_reason;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// Ya hay un servicio con ese nombre.
    AlreadyExists,
    /// Está borrado, pero sigue ahí hasta que lo suelte quien lo tenga abierto.
    BeingDeleted,
    /// Este programa no lo ha arrancado Windows como servicio.
    NotStartedByWindows,
    /// Arrancó y se paró enseguida, con este error.
    Stopped(WindowsError),
    /// No terminó de arrancar o de parar a tiempo.
    Timeout,
    Other(ProbeReason),
}

impl ServiceError {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match self {
            Self::AlreadyExists => fixed(
                "ya hay un servicio con ese nombre",
                "there is already a service with that name",
            ),
            Self::BeingDeleted => fixed(
                "Windows lo está borrando; terminará cuando cierres la ventana de Servicios o al \
                 reiniciar el PC",
                "Windows is deleting it; it will finish when you close the Services window or \
                 restart the PC",
            ),
            Self::NotStartedByWindows => fixed(
                "este programa lo arranca Windows, como servicio: no se puede ejecutar a mano",
                "this program is started by Windows, as a service: it cannot be run by hand",
            ),
            Self::Stopped(error) => tr!(
                lang,
                "el servicio arrancó, pero se paró: {error}",
                "the service started, but it stopped: {error}"
            ),
            Self::Timeout => fixed(
                "el servicio no contesta a tiempo",
                "the service does not answer in time",
            ),
            Self::Other(reason) => reason.text(lang),
        }
    }
}

/// En español, para los tests y el desarrollo; al usuario se le enseña `text`.
impl fmt::Display for ServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

impl std::error::Error for ServiceError {}

impl From<ProbeReason> for ServiceError {
    fn from(reason: ProbeReason) -> Self {
        Self::Other(reason)
    }
}

impl From<windows::core::Error> for ServiceError {
    fn from(error: windows::core::Error) -> Self {
        let is = |code: WIN32_ERROR| error.code() == code.to_hresult();
        if is(ERROR_SERVICE_EXISTS) || is(ERROR_DUPLICATE_SERVICE_NAME) {
            Self::AlreadyExists
        } else if is(ERROR_SERVICE_MARKED_FOR_DELETE) {
            Self::BeingDeleted
        } else if is(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            Self::NotStartedByWindows
        } else {
            Self::Other(windows_reason(&error))
        }
    }
}
