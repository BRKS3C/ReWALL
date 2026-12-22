//! Quién puede abrir el pipe, y de quién es.

use std::mem::size_of;
use std::os::windows::io::OwnedHandle;

use windows::Win32::Foundation::{ERROR_INVALID_SECURITY_DESCR, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetKernelObjectSecurity, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
};
use windows::core::{BOOL, Error, HSTRING, Result};

use crate::handle::raw;
use crate::sid;

/// Lo que puede hacer un usuario con el pipe, y lo que pide el cliente al abrirlo: leer y escribir
/// (`FILE_GENERIC_READ | FILE_GENERIC_WRITE`) **sin** `FILE_CREATE_PIPE_INSTANCE` (`0x4`).
///
/// Es el mismo bit que `FILE_APPEND_DATA`, y por eso `GENERIC_WRITE` lo lleva: quien lo tuviera podría
/// crear instancias del pipe y hacerse pasar por el servicio ante otros clientes.
pub(super) const CLIENT_ACCESS: u32 = 0x0012_019B;

/// SYSTEM (`S-1-5-18`) y Administradores (`S-1-5-32-544`).
const TRUSTED_OWNERS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// La ACL del pipe, en SDDL. `P`: no hereda nada.
///
/// 1. La red (`NU`), denegada, también a un administrador.
/// 2. SYSTEM (`SY`) y Administradores (`BA`), control total.
/// 3. Usuarios interactivos (`IU`: los que han iniciado sesión en el PC, también por Escritorio
///    remoto), [`CLIENT_ACCESS`].
///
/// `account` es solo para los tests sin administrador: el SID del usuario, que también tiene control
/// total, porque el servidor es él.
pub(super) fn sddl(account: Option<&str>) -> String {
    let mut text = format!("D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x{CLIENT_ACCESS:x};;;IU)");
    if let Some(sid) = account {
        text.push_str(&format!("(A;;FA;;;{sid})"));
    }
    text
}

/// Un descriptor de seguridad que reservó Windows; se libera al soltarlo.
pub(super) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub(super) fn from_sddl(sddl: &str) -> Result<Self> {
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: la cadena termina en cero y vive durante la llamada; `descriptor` es una salida
        // válida, y sin pedir el tamaño.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }?;
        Ok(Self(descriptor))
    }

    /// Para crear un objeto con él, que no heredan los procesos hijos. Vale mientras viva `self`.
    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: BOOL(0),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: lo reservó `ConvertStringSecurityDescriptorToSecurityDescriptorW`, que pide
        // liberarlo con `LocalFree`, y este guardián es su único dueño.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// El dueño del pipe, como SID. Nadie puede crear un objeto a nombre de otro sin ser administrador.
pub(super) fn owner(pipe: &OwnedHandle) -> Result<String> {
    /// Sitio para un descriptor que solo lleva el dueño: la cabecera (20 bytes) y el SID más largo.
    const WORDS: usize = (64 + SECURITY_MAX_SID_SIZE as usize) / 8;
    let mut buffer = [0u64; WORDS];
    let descriptor = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast());
    let mut needed = 0u32;
    // SAFETY: el pipe está abierto con `READ_CONTROL`; `buffer` es nuestro, está alineado a 8 y se pasa
    // su tamaño. Si no cabe, da un error.
    unsafe {
        GetKernelObjectSecurity(
            raw(pipe),
            OWNER_SECURITY_INFORMATION.0,
            Some(descriptor),
            u32::try_from(size_of_val(&buffer)).unwrap_or(0),
            &mut needed,
        )
    }?;
    let mut owner = PSID::default();
    let mut defaulted = BOOL(0);
    // SAFETY: `buffer` tiene el descriptor que acaba de escribir Windows; las dos salidas son válidas.
    unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) }?;
    // SAFETY: `owner` es nulo (sin dueño) o apunta al SID que hay dentro de `buffer`, aún vivo.
    unsafe { sid::to_text(owner) }.ok_or_else(|| Error::from(ERROR_INVALID_SECURITY_DESCR))
}

/// ¿Solo lo ha podido crear el sistema o un administrador?
pub(super) fn is_trusted_owner(sid: &str) -> bool {
    TRUSTED_OWNERS.contains(&sid)
}
