//! Los handles de Windows, con [`OwnedHandle`] de la biblioteca estándar: se cierran con `Drop`.

use std::os::windows::io::{AsRawHandle, OwnedHandle};

use windows::Win32::Foundation::HANDLE;

/// El handle, para pasárselo a Windows. Vale mientras viva `handle`.
pub(crate) fn raw(handle: &OwnedHandle) -> HANDLE {
    HANDLE(handle.as_raw_handle())
}
