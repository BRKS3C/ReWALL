//! Los archivos del historial: `%ProgramData%\ReWALL`, detrás de [`Storage`] para probarlo con un disco falso.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::PathBuf;
use std::sync::Arc;

use rewall_model::{FolderProblem, ProbeReason, WindowsCode, WindowsError};
use rewall_sys::{PrivateFolder, program_data};

/// Lo más que se lee de un archivo. Los que escribe ReWALL no llegan.
const MAX_FILE: u64 = 4 * 1024 * 1024;

/// Una carpeta con archivos.
pub trait Storage: Send + Sync {
    fn names(&self) -> io::Result<Vec<String>>;
    /// Un archivo entero.
    fn read(&self, name: &str) -> io::Result<Vec<u8>>;
    fn read_at(&self, name: &str, from: u64, len: usize) -> io::Result<Vec<u8>>;
    /// Escribe `bytes` a partir de `from` y corta ahí el archivo, que se crea si no está. Si falla, puede quedar
    /// una parte.
    fn write_at(&self, name: &str, from: u64, bytes: &[u8]) -> io::Result<()>;
    /// Cambia el archivo entero por otro. Si falla o se corta, sigue el que había.
    fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()>;
    fn remove(&self, name: &str) -> io::Result<()>;
}

/// Donde un servicio guarda lo suyo.
pub(crate) fn folder_of(service: &str) -> Result<PathBuf, ProbeReason> {
    Ok(program_data()?.join(service))
}

/// La carpeta de un servicio, lista para guardar en ella.
pub(crate) fn of_service(service: &str) -> Result<Arc<dyn Storage>, FolderProblem> {
    let folder = DiskFolder(PrivateFolder::open_or_create(&folder_of(service)?)?);
    // El que hubiera, si el servicio se cortó mientras lo escribía.
    let _ = folder.remove(NEW);
    Ok(Arc::new(folder))
}

/// Un archivo a medio escribir de [`Storage::replace`].
const NEW: &str = "new.tmp";

/// La carpeta de verdad. Lo que hay dentro solo lo han podido crear SYSTEM y los administradores, y mientras
/// está abierta nadie la cambia por otra ([`PrivateFolder`]): por eso basta con abrir los archivos por su
/// nombre.
struct DiskFolder(PrivateFolder);

impl DiskFolder {
    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
}

impl Storage for DiskFolder {
    fn names(&self) -> io::Result<Vec<String>> {
        let entries = fs::read_dir(self.0.path())?;
        // Un nombre que no es Unicode no es del historial.
        let names = entries.map(|entry| Ok(entry?.file_name().into_string().ok()));
        names.filter_map(io::Result::transpose).collect()
    }

    fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let file = File::open(self.path(name))?;
        file.take(MAX_FILE + 1).read_to_end(&mut bytes)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        Ok(bytes)
    }

    fn read_at(&self, name: &str, from: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut file = File::open(self.path(name))?;
        file.seek(SeekFrom::Start(from))?;
        let mut bytes = vec![0; len];
        file.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    fn write_at(&self, name: &str, from: u64, bytes: &[u8]) -> io::Result<()> {
        let mut options = OpenOptions::new();
        // Lo que ya tiene no se borra: solo lo que haya detrás de `from`.
        options.write(true).create(true).truncate(false);
        let mut file = options.open(self.path(name))?;
        file.set_len(from)?;
        file.seek(SeekFrom::Start(from))?;
        file.write_all(bytes)
    }

    fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let new = self.path(NEW);
        let write = || {
            let mut file = File::create(&new)?;
            file.write_all(bytes)?;
            // Antes de darle el nombre: si se va la luz, que no quede vacío.
            file.sync_all()?;
            drop(file);
            fs::rename(&new, self.path(name))
        };
        write().inspect_err(|_| {
            let _ = fs::remove_file(&new);
        })
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        fs::remove_file(self.path(name))
    }
}

/// Lo que dice Windows de un error del disco.
pub(crate) fn disk_reason(error: &io::Error) -> ProbeReason {
    let code = error
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok());
    let Some(code) = code else {
        return ProbeReason::windows_message(error.to_string());
    };
    let text = error.to_string();
    // La biblioteca estándar le añade el número, que aquí va aparte.
    let message = text
        .strip_suffix(&format!(" (os error {code})"))
        .unwrap_or(&text);
    ProbeReason::Windows(WindowsError {
        code: WindowsCode::Win32(code),
        message: message.to_owned(),
    })
}
