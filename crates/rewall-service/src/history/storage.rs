//! Los archivos del historial: `%ProgramData%\ReWALL`, detrás de [`Storage`] para probarlo con un disco falso.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rewall_model::{FolderProblem, ProbeReason, WindowsCode, WindowsError};
use rewall_sys::{FolderOwner, HeldFolder, PrivateFolder, folder_owner, program_data};

use super::file_number;
use crate::alerts::STATE_FILE;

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

/// Borra el historial de un servicio que ya no está en marcha, con su carpeta. `false` si no había. `insist`
/// repite lo que falle, si quiere.
///
/// En `%ProgramData%` cualquiera puede crear algo con ese nombre, o dárselo a la carpeta de otro programa: entera
/// solo se borra la que es de ReWALL sin duda. De una que podría serlo, solo los archivos del historial, y ella si
/// se queda vacía. Lo demás no se toca, y no impide desinstalar.
pub(crate) fn remove(
    folder: &Path,
    insist: impl Fn(&mut dyn FnMut() -> io::Result<bool>) -> io::Result<bool>,
) -> Result<bool, ProbeReason> {
    // Primero se mira sin pedir nada que otro pueda impedir: una carpeta ajena no impide desinstalar.
    if matches!(
        folder_owner(folder)?,
        FolderOwner::Missing | FolderOwner::Other
    ) {
        return Ok(false);
    }
    // Recién parado el servicio, puede tardar en soltarla.
    let mut held = Ok(None);
    let _ = insist(&mut || {
        held = HeldFolder::open(folder);
        match held {
            Ok(_) => Ok(true),
            Err(_) => Err(io::ErrorKind::Other.into()),
        }
    });
    let Some(held) = held? else { return Ok(false) };
    // De quién es la que se ha abierto, que es la que se borra.
    let owner = held.owner()?;
    remove_held(held, owner, insist).map_err(|error| disk_reason(&error))
}

fn remove_held(
    held: HeldFolder,
    owner: FolderOwner,
    insist: impl Fn(&mut dyn FnMut() -> io::Result<bool>) -> io::Result<bool>,
) -> io::Result<bool> {
    match owner {
        FolderOwner::Missing | FolderOwner::Other => Ok(false),
        // En esta solo mandan SYSTEM y los administradores. `remove_dir_all` la abre una vez y no sigue enlaces.
        FolderOwner::Rewall => {
            let folder = held.path().to_owned();
            drop(held);
            insist(&mut || match fs::remove_dir_all(&folder) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                _ => Ok(true),
            })
        }
        // Retenida durante todos los intentos (F-b67d5bcbe4).
        FolderOwner::System => insist(&mut || remove_files(&held)),
    }
}

/// Borra los archivos del historial que haya en la carpeta, y ella si se queda vacía. `false` si no era suya: no
/// había ninguno y tiene otras cosas.
///
/// Se enumera y se borra por la carpeta abierta, sin volver a su ruta.
fn remove_files(folder: &HeldFolder) -> io::Result<bool> {
    let (mut ours, mut others) = (false, false);
    folder.for_each_name(|name| {
        let name = name
            .to_str()
            .filter(|name| *name == NEW || *name == STATE_FILE || file_number(name).is_some());
        match name {
            Some(name) if folder.remove_file(name)? => ours = true,
            _ => others = true,
        }
        Ok(())
    })?;
    if !others {
        folder.remove_if_empty()?;
    }
    Ok(ours || !others)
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
pub(super) fn disk_reason(error: &io::Error) -> ProbeReason {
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

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::os::windows::fs::OpenOptionsExt as _;

    use super::*;

    /// Desinstalar borra también lo que guardan los avisos.
    #[test]
    fn el_estado_de_los_avisos_tambien_es_del_historial() {
        let folder = std::env::temp_dir().join(format!("ReWALL-avisos-{}", std::process::id()));
        fs::create_dir(&folder).expect("se crea");
        for name in ["history-1.jsonl", crate::alerts::STATE_FILE] {
            fs::write(folder.join(name), b"x").expect("se escribe");
        }
        assert!(remove_files(&held(&folder)).expect("se borra"));
        assert!(!folder.exists(), "no queda nada");
    }

    /// F-b67d5bcbe4: en una carpeta que podría ser de otro, ni cambiándola por un enlace entre un intento y
    /// otro se borra nada de fuera.
    #[test]
    fn si_cambian_la_carpeta_entre_intentos_no_borra_nada_de_fuera() {
        let root = std::env::temp_dir().join(format!("ReWALL-cambiada-{}", std::process::id()));
        let (folder, outside) = (root.join("ReWALL"), root.join("de-otro"));
        for folder in [&folder, &outside] {
            fs::create_dir_all(folder).expect("se crea");
            fs::write(folder.join("history-1.jsonl"), b"x").expect("se escribe");
        }
        // En uso: se puede leer, no borrar.
        let in_use = OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(folder.join("history-1.jsonl"))
            .expect("se abre");
        let in_use = RefCell::new(Some(in_use));
        let removed = remove_held(held(&folder), FolderOwner::System, |attempt| {
            assert!(attempt().is_err(), "está en uso");
            in_use.take();
            if fs::rename(&folder, root.join("apartada")).is_ok() {
                junction(&folder, &outside);
            }
            attempt()
        });
        assert!(outside.join("history-1.jsonl").exists(), "no es suyo");
        assert!(removed.expect("se borra"));
        assert!(!folder.exists());
        fs::remove_dir_all(&root).expect("se limpia");
    }

    /// Una carpeta que no es de ReWALL no impide desinstalar, ni aunque su dueño la tenga abierta sin compartirla.
    #[test]
    fn una_carpeta_ajena_retenida_por_su_dueno_no_hace_fallar() {
        let folder = std::env::temp_dir().join(format!("ReWALL-retenida-{}", std::process::id()));
        fs::create_dir(&folder).expect("se crea");
        // Lo que crea un administrador puede salir de Administradores: entonces no es ajena.
        if !rewall_sys::wfp::is_elevated() {
            // FILE_LIST_DIRECTORY, sin compartir, y FILE_FLAG_BACKUP_SEMANTICS.
            let held = OpenOptions::new()
                .access_mode(1)
                .share_mode(0)
                .custom_flags(0x0200_0000)
                .open(&folder)
                .expect("se abre");
            assert_eq!(remove(&folder, |attempt| attempt()), Ok(false));
            drop(held);
        }
        fs::remove_dir(&folder).expect("sigue ahí");
    }

    fn held(folder: &Path) -> HeldFolder {
        HeldFolder::open(folder).expect("se abre").expect("existe")
    }

    fn junction(link: &Path, target: &Path) {
        let done = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("se ejecuta mklink");
        assert!(done.status.success(), "no se crea el enlace");
    }

    /// En una carpeta que podría ser de otro programa.
    #[test]
    fn de_una_carpeta_dudosa_solo_se_borra_lo_del_historial() {
        let folder = std::env::temp_dir().join(format!("ReWALL-dudosa-{}", std::process::id()));
        let file = |name: &str| fs::write(folder.join(name), b"x").expect("se escribe");
        let left = || {
            let entries = fs::read_dir(&folder).expect("sigue ahí");
            let mut names: Vec<_> = entries.map(|e| e.unwrap().file_name()).collect();
            names.sort();
            names
        };
        fs::create_dir(&folder).expect("se crea");
        let others = ["history-01.jsonl", "history-x.jsonl", "licencia.txt"];
        for name in ["history-1.jsonl", "history-20.jsonl", NEW]
            .iter()
            .chain(&others)
        {
            file(name);
        }
        fs::create_dir(folder.join("history-3.jsonl")).expect("se crea");
        assert!(
            remove_files(&held(&folder)).expect("se borra"),
            "había historial"
        );
        assert_eq!(left(), [others[0], "history-3.jsonl", others[1], others[2]]);
        assert!(!remove_files(&held(&folder)).expect("no falla"), "ya no");
        assert_eq!(left().len(), 4);

        for name in others {
            fs::remove_file(folder.join(name)).expect("se quita");
        }
        fs::remove_dir(folder.join("history-3.jsonl")).expect("se quita");
        file("history-1.jsonl");
        assert!(remove_files(&held(&folder)).expect("se borra"));
        assert!(!folder.exists(), "vacía, también ella");
    }
}
