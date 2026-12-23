//! Lo que la interfaz hace consigo misma al arrancar.

use std::os::windows::io::{FromRawHandle as _, OwnedHandle};

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories, SetDllDirectoryW,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::core::{HSTRING, w};

/// Desde ahora, las DLL que se carguen salen solo de System32: ni de la carpeta del programa ni de la actual.
///
/// La interfaz vale para pedir cambios al servicio se lance desde donde se lance (D26), también a través de
/// un enlace cuya carpeta controle otro. Las que importa directamente las resuelve Windows antes de llegar
/// aquí: para ellas, el programa se enlaza con `/DEPENDENTLOADFLAG:0x800` (`rewall-ui/build.rs`).
pub fn restrict_dll_search() -> std::io::Result<()> {
    // SAFETY: una bandera fija y un texto vacío terminado en cero.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)?;
        SetDllDirectoryW(w!(""))?;
    }
    Ok(())
}

/// Que solo haya una interfaz en cada sesión de Windows.
#[derive(Debug)]
pub struct SingleInstance(#[allow(dead_code, reason = "solo se guarda abierto")] OwnedHandle);

impl SingleInstance {
    /// `None` si ya hay otra en esta sesión, o si no se puede saber.
    pub fn acquire(name: &str) -> Option<Self> {
        let name = HSTRING::from(format!(r"Local\{name}"));
        // SAFETY: el nombre termina en cero y vive durante la llamada.
        let handle = unsafe { CreateMutexW(None, false, &name) }.ok()?;
        // SAFETY: consulta el error de la llamada anterior, sin nada en medio.
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        // SAFETY: lo acaba de abrir `CreateMutexW` y nadie más lo cierra.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle.0) };
        (!existed).then_some(Self(handle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solo_una_instancia_por_nombre() {
        let name = format!("ReWALL-test-instancia-{}", std::process::id());
        let first = SingleInstance::acquire(&name);
        assert!(first.is_some());
        assert!(SingleInstance::acquire(&name).is_none());
        drop(first);
        assert!(SingleInstance::acquire(&name).is_some());
    }
}
