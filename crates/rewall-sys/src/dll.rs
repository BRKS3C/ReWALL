//! De dónde salen las DLL que carga un programa de ReWALL.

use windows::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories, SetDllDirectoryW,
};
use windows::core::w;

/// Desde ahora, las DLL que se carguen salen solo de System32: ni de la carpeta del programa ni de la actual.
///
/// `rewall.exe` se ejecuta elevado y la interfaz vale para pedir cambios al servicio, y los dos se lanzan
/// desde donde sea, también desde una carpeta (o un enlace) que controle otro (D26). Las DLL que importan
/// directamente las resuelve Windows antes de llegar aquí: para ellas, se enlazan con
/// `/DEPENDENTLOADFLAG:0x800` (`.cargo/config.toml`).
pub fn restrict_dll_search() -> std::io::Result<()> {
    // SAFETY: una bandera fija y un texto vacío terminado en cero.
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)?;
        SetDllDirectoryW(w!(""))?;
    }
    Ok(())
}
