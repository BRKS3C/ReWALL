//! Los SID, como texto (`S-1-5-18`), y las cadenas que reserva Windows para darlos.

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{IsValidSid, PSID};
use windows::core::PWSTR;

/// Una cadena que reservó Windows con `LocalAlloc`; se libera con `LocalFree` al soltarla.
pub(crate) struct LocalString(pub(crate) PWSTR);

impl Drop for LocalString {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: la cadena la reservó `ConvertSidToStringSidW` o
            // `ConvertSecurityDescriptorToStringSecurityDescriptorW`, que piden liberarla con
            // `LocalFree`, y este guardián es su único dueño.
            unsafe { LocalFree(Some(HLOCAL(self.0.0.cast()))) };
        }
    }
}

/// El SID como texto, en una cadena de Windows. `None` si no es válido.
///
/// # Safety
/// `sid` apunta a un SID entero: al menos sus 8 bytes de cabecera y las subautoridades que dice
/// tener.
pub(crate) unsafe fn to_local_string(sid: PSID) -> Option<LocalString> {
    // SAFETY: `IsValidSid` lee la cabecera y comprueba la revisión y el número de subautoridades
    // (como mucho 15: 68 bytes); quien llama da el SID entero.
    if sid.is_invalid() || !unsafe { IsValidSid(sid) }.as_bool() {
        return None;
    }
    let mut out = LocalString(PWSTR::null());
    // SAFETY: SID válido y una salida válida, que libera `out`.
    unsafe { ConvertSidToStringSidW(sid, &mut out.0) }.ok()?;
    Some(out)
}

/// El SID como texto. `None` si no es válido.
///
/// # Safety
/// Como en [`to_local_string`].
pub(crate) unsafe fn to_text(sid: PSID) -> Option<String> {
    // SAFETY: lo garantiza quien llama.
    let text = unsafe { to_local_string(sid) }?;
    // SAFETY: es una cadena terminada en cero que vive hasta que se suelte `text`.
    unsafe { text.0.to_string() }.ok()
}
