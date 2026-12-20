//! ¿Se ejecuta este proceso elevado? Lo dice su token (`TokenElevation`).

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// El token del proceso; se cierra al soltarlo.
struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: el handle lo abrió `OpenProcessToken` y solo se cierra aquí, una vez.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// `true` si el token del proceso está elevado (administrador con el UAC aceptado, o la tarea
/// `\Claude\AdminRunner`). Si no se puede consultar, `false`: nunca se da por elevado.
pub fn is_elevated() -> bool {
    let mut token = Token(HANDLE::default());
    // SAFETY: `GetCurrentProcess` da un pseudo-handle que no hace falta cerrar; `token.0` es
    // una salida válida y, si se abre, lo cierra `Token`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token.0) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: token abierto con `TOKEN_QUERY` y un búfer del tamaño que se indica.
    let read = unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&raw mut elevation).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    read.is_ok() && elevation.TokenIsElevated != 0
}
