//! De quién es un objeto de Windows y quién puede usarlo.

use std::mem::size_of;
use std::os::windows::io::AsRawHandle;

use windows::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_SECURITY_DESCR, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, GetSecurityDescriptorOwner,
    OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
};
use windows::core::{BOOL, Error, HSTRING, PWSTR, Result};

use crate::handle::raw;
use crate::sid::{self, LocalString};

/// SYSTEM (`S-1-5-18`) y Administradores (`S-1-5-32-544`).
const TRUSTED_OWNERS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// Un descriptor no puede medir mucho más: una ACL mide como mucho 64 KiB.
const MAX_DESCRIPTOR_BYTES: usize = 128 * 1024;

/// Un descriptor de seguridad que reservó Windows; se libera al soltarlo.
pub(crate) struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> Result<Self> {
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
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: BOOL(0),
        }
    }
}

impl SecurityDescriptor {
    /// Vale mientras viva `self`.
    pub(crate) fn as_ptr(&self) -> *const SECURITY_DESCRIPTOR {
        self.0.0.cast()
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: lo reservó `ConvertStringSecurityDescriptorToSecurityDescriptorW`, que pide
        // liberarlo con `LocalFree`, y este guardián es su único dueño.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// Lo que pide `what` del descriptor de seguridad de un objeto abierto con `READ_CONTROL`. En palabras de 8
/// bytes, por su alineación.
fn read(object: &impl AsRawHandle, what: OBJECT_SECURITY_INFORMATION) -> Result<Vec<u64>> {
    let mut buffer = vec![0u64; 64];
    loop {
        let bytes = buffer.len() * size_of::<u64>();
        let mut needed = 0u32;
        // SAFETY: el objeto está abierto; `buffer` es nuestro, está alineado a 8 y se pasa su tamaño. Si no
        // cabe, da un error y dice cuánto hace falta.
        let result = unsafe {
            GetKernelObjectSecurity(
                raw(object),
                what.0,
                Some(PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast())),
                u32::try_from(bytes).unwrap_or(0),
                &mut needed,
            )
        };
        let needed = usize::try_from(needed).unwrap_or(usize::MAX);
        match result {
            Ok(()) => return Ok(buffer),
            Err(error)
                if error.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult()
                    && (bytes + 1..=MAX_DESCRIPTOR_BYTES).contains(&needed) =>
            {
                buffer = vec![0u64; needed.div_ceil(size_of::<u64>())];
            }
            Err(error) => return Err(error),
        }
    }
}

/// El dueño de un objeto abierto con `READ_CONTROL`, como SID. Nadie puede crear un objeto a nombre de otro
/// sin ser administrador.
pub(crate) fn owner(object: &impl AsRawHandle) -> Result<String> {
    let mut buffer = read(object, OWNER_SECURITY_INFORMATION)?;
    let descriptor = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast());
    let mut owner = PSID::default();
    let mut defaulted = BOOL(0);
    // SAFETY: `buffer` tiene el descriptor que acaba de escribir Windows; las dos salidas son válidas.
    unsafe { GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) }?;
    // SAFETY: `owner` es nulo (sin dueño) o apunta al SID que hay dentro de `buffer`, aún vivo.
    unsafe { sid::to_text(owner) }.ok_or_else(|| Error::from(ERROR_INVALID_SECURITY_DESCR))
}

/// La ACL de un objeto abierto con `READ_CONTROL`, en SDDL (`D:P(A;;FA;;;SY)…`).
pub(crate) fn dacl(object: &impl AsRawHandle) -> Result<String> {
    let mut buffer = read(object, DACL_SECURITY_INFORMATION)?;
    let mut text = LocalString(PWSTR::null());
    // SAFETY: `buffer` tiene el descriptor que acaba de escribir Windows; `text` es una salida válida que se
    // libera sola.
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast()),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text.0,
            None,
        )
    }?;
    if text.0.is_null() {
        return Err(ERROR_INVALID_SECURITY_DESCR.into());
    }
    // SAFETY: es una cadena de Windows terminada en cero que vive hasta que se suelte `text`.
    unsafe { text.0.to_string() }.map_err(|_| ERROR_INVALID_SECURITY_DESCR.into())
}

/// ¿Solo lo ha podido crear el sistema o un administrador?
pub(crate) fn is_trusted_owner(sid: &str) -> bool {
    TRUSTED_OWNERS.contains(&sid)
}
