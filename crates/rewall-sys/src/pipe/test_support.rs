//! Apoyo a los tests del pipe, los de este crate y los de administrador (feature `test-support`): lo que
//! haría otro programa sin usar [`PipeServer`](super::PipeServer) ni [`PipeClient`](super::PipeClient).
//! Nunca entra en ReWALL.

use std::io;
use std::mem::size_of_val;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, PSECURITY_DESCRIPTOR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};
use windows::core::{Error, PWSTR};

use super::endpoint::Endpoint;
use super::security::{CLIENT_ACCESS, SecurityDescriptor, owner};
use super::stream::io_error;
use crate::handle::raw;
use crate::sid::LocalString;

/// Crea una instancia del pipe, que admite clientes de la red y sitio para más instancias. `sddl`, su
/// ACL si es la primera; `None`, la que ponga Windows.
pub fn create_instance(endpoint: &Endpoint, sddl: Option<&str>) -> io::Result<OwnedHandle> {
    let security = sddl
        .map(SecurityDescriptor::from_sddl)
        .transpose()
        .map_err(|error| io_error(&error))?;
    let attributes = security.as_ref().map(SecurityDescriptor::attributes);
    // SAFETY: el nombre termina en cero, y él, los atributos y el descriptor al que apuntan viven durante
    // la llamada.
    let pipe = unsafe {
        CreateNamedPipeW(
            endpoint.path(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE,
            255,
            4096,
            4096,
            0,
            attributes.as_ref().map(std::ptr::from_ref),
        )
    };
    owned(if pipe.is_invalid() {
        Err(Error::from_thread())
    } else {
        Ok(pipe)
    })
}

/// Abre el pipe con los permisos que da la ACL a un usuario, sin comprobar de quién es.
pub fn open(endpoint: &Endpoint) -> io::Result<OwnedHandle> {
    // SAFETY: el nombre termina en cero y vive durante la llamada; sin atributos de seguridad ni
    // plantilla.
    owned(unsafe {
        CreateFileW(
            endpoint.path(),
            CLIENT_ACCESS,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    })
}

fn owned(handle: windows::core::Result<HANDLE>) -> io::Result<OwnedHandle> {
    match handle {
        // SAFETY: el handle se acaba de abrir y nadie más lo cierra.
        Ok(handle) => Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) }),
        Err(error) => Err(io_error(&error)),
    }
}

/// El dueño (su SID) y la ACL (en SDDL) de un pipe abierto, según Windows.
pub fn owner_and_dacl(pipe: &OwnedHandle) -> io::Result<(String, String)> {
    let owner = owner(pipe).map_err(|error| io_error(&error))?;
    let mut buffer = [0u64; 128];
    let descriptor = PSECURITY_DESCRIPTOR(buffer.as_mut_ptr().cast());
    let mut needed = 0;
    let mut text = LocalString(PWSTR::null());
    // SAFETY: el pipe está abierto con `READ_CONTROL`; `buffer` es nuestro, alineado a 8 y se pasa su
    // tamaño; `text` es una salida válida que se libera sola, y si no hay error termina en cero.
    let dacl = unsafe {
        GetKernelObjectSecurity(
            raw(pipe),
            DACL_SECURITY_INFORMATION.0,
            Some(descriptor),
            u32::try_from(size_of_val(&buffer)).unwrap_or(0),
            &mut needed,
        )?;
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text.0,
            None,
        )?;
        text.0.to_string()
    };
    Ok((owner, dacl.map_err(io::Error::other)?))
}
