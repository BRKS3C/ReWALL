//! Una carpeta en la que solo entran SYSTEM y los administradores, dentro de otra en la que cualquiera puede
//! crear cosas: `%ProgramData%\ReWALL`.
//!
//! Cualquier usuario puede haber creado antes algo con ese nombre: una carpeta suya, en la que podría leer lo
//! de los demás o cambiarlo, o un enlace a otro sitio, para que el servicio escriba o borre donde él no puede
//! (`THREAT-MODEL.md`, P1). Por eso:
//!
//! - Se llega a ella sin seguir enlaces (`files.rs`) y se crea **con su dueño y su ACL**, de una vez.
//! - Si ya hay algo, se usa solo si es una carpeta de verdad, su dueño es SYSTEM o Administradores (nadie más
//!   puede crear algo a su nombre) y su ACL es exactamente la que pone ReWALL. Si no, ni se toca.
//! - Se mantiene abierta mientras se usa, sin dejar que nadie la borre ni le cambie el nombre. Así su ruta
//!   lleva siempre a ella, y lo de dentro, que solo pueden haber creado SYSTEM y los administradores, se
//!   puede abrir por su nombre.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};

use rewall_model::{FolderProblem, ProbeReason, ProbeSubject};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_MODE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
};

use crate::files::{
    self, LocalPath, OpenError, SHARE_ALL, Want, check_attributes, check_case_insensitive,
    create_folder, delete_on_close, open_child, windows_reason,
};
use crate::security::{SecurityDescriptor, dacl, is_trusted_owner, owner};
use crate::{registry, win32_error};

/// Leer lo que hay en ella: sin pedir ningún acceso a los datos, Windows no tendría en cuenta que no se deja
/// borrar.
const ACCESS: FILE_ACCESS_RIGHTS =
    FILE_ACCESS_RIGHTS(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0);

/// Sin `FILE_SHARE_DELETE`: ni se borra ni cambia de nombre mientras está abierta.
pub(crate) const SHARE: FILE_SHARE_MODE = FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0);

/// Su ACL, en SDDL, sin decir si hereda: control total para SYSTEM y Administradores, también en lo de
/// dentro, y nada para los demás.
const ENTRIES: &str = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// `%ProgramData%`, sin mirar las variables de entorno.
pub fn program_data() -> Result<PathBuf, ProbeReason> {
    registry::program_data()
        .map_err(|code| ProbeReason::Windows(win32_error(code)))?
        .ok_or(ProbeReason::NotFound)
}

/// Una carpeta de ReWALL, abierta y comprobada.
#[derive(Debug)]
pub struct PrivateFolder {
    path: PathBuf,
    _open: OwnedHandle,
}

impl PrivateFolder {
    /// Abre `path`, o la crea si no hay nada con ese nombre. La carpeta que la contiene ya existe.
    pub fn open_or_create(path: &Path) -> Result<Self, FolderProblem> {
        Self::for_account(path, None)
    }

    /// `account` es solo para los tests sin administrador, que no pueden crear nada a nombre de
    /// Administradores: el SID del usuario, que hace de dueño y también tiene control total.
    fn for_account(path: &Path, account: Option<&str>) -> Result<Self, FolderProblem> {
        let entries = match account {
            Some(sid) => format!("{ENTRIES}(A;OICI;FA;;;{sid})"),
            None => ENTRIES.to_owned(),
        };
        let owner_sid = account.unwrap_or("BA");
        let security = SecurityDescriptor::from_sddl(&format!("O:{owner_sid}D:P{entries}"))
            .map_err(|error| windows_reason(&error))?;

        let (parent, name) = split(path)?;
        let parent = parent.open_no_follow(FILE_READ_ATTRIBUTES, Want::Any)?;
        let parent = parent.file();
        check_case_insensitive(parent)?;
        let folder = match create_folder(parent, &name, ACCESS, SHARE, &security)? {
            Some(folder) => folder,
            None => existing(parent, &name, ACCESS, SHARE)?,
        };
        let open = OwnedHandle::from(folder);
        // También la recién creada: en una unidad sin permisos (FAT) no los tendría.
        let owner = owner(&open).map_err(|error| windows_reason(&error))?;
        if !is_trusted_owner(&owner) && account != Some(owner.as_str()) {
            return Err(FolderProblem::ForeignOwner);
        }
        let dacl = dacl(&open).map_err(|error| windows_reason(&error))?;
        if !is_expected(&dacl, &entries) {
            return Err(FolderProblem::OtherPermissions);
        }
        Ok(Self {
            path: path.to_owned(),
            _open: open,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// `D:P` es "no hereda nada". `AI` solo dice que alguna vez se repartieron los permisos heredables.
fn is_expected(dacl: &str, entries: &str) -> bool {
    dacl.strip_prefix("D:P")
        .map(|rest| rest.strip_prefix("AI").unwrap_or(rest))
        == Some(entries)
}

/// La carpeta que contiene `path`, y su nombre.
pub(crate) fn split(path: &Path) -> Result<(LocalPath, Vec<u16>), FolderProblem> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(ProbeReason::BadPathElement.into());
    };
    let what = ProbeSubject::AnyFolder;
    // La ruta entera, por su longitud y sus elementos.
    LocalPath::new(path, &what).map_err(|error| error.reason)?;
    let parent = LocalPath::new(parent, &what).map_err(|error| error.reason)?;
    let name: Vec<u16> = name.encode_wide().collect();
    if name.contains(&u16::from(b':')) {
        return Err(ProbeReason::BadPathElement.into());
    }
    Ok((parent, name))
}

/// Lo que ya hay con ese nombre, si es una carpeta.
fn existing(
    parent: &files::OwnedHandle,
    name: &[u16],
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
) -> Result<files::OwnedHandle, FolderProblem> {
    let found = open_child(parent, name, access, share)?;
    if check_attributes(&found)? & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Err(FolderProblem::NotAFolder);
    }
    Ok(found)
}

impl From<OpenError> for FolderProblem {
    fn from(error: OpenError) -> Self {
        match error {
            OpenError::Link | OpenError::Reparse(_) | OpenError::Offline => Self::NotAFolder,
            other => other.reason().into(),
        }
    }
}

/// De quién es lo que hay en una ruta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderOwner {
    /// No hay nada.
    Missing,
    /// Es una carpeta de verdad, de SYSTEM o de Administradores y con la ACL que pone ReWALL: lo que tiene solo lo
    /// han podido poner ellos, y nadie más le ha podido dar ese nombre.
    Rewall,
    /// Es de SYSTEM o de Administradores, con otra ACL. Puede ser la de ReWALL, si un administrador ha entrado en
    /// ella con el Explorador, que le añade permisos. O la de otro programa: si deja que los usuarios la modifiquen,
    /// cualquiera le ha podido dar ese nombre.
    System,
    /// Es de otro, o es un enlace o un archivo.
    Other,
}

/// De quién es la carpeta `path`, sin seguir enlaces.
pub fn folder_owner(path: &Path) -> Result<FolderOwner, ProbeReason> {
    let result = split(path).and_then(|(parent, name)| {
        let parent = parent.open_no_follow(FILE_READ_ATTRIBUTES, Want::Any)?;
        check_case_insensitive(parent.file())?;
        let access = FILE_ACCESS_RIGHTS(FILE_READ_ATTRIBUTES.0 | READ_CONTROL.0);
        owner_of(&existing(parent.file(), &name, access, SHARE)?)
    });
    result.or_else(unopened)
}

/// De quién es una carpeta abierta con `READ_CONTROL`.
fn owner_of(folder: &files::OwnedHandle) -> Result<FolderOwner, FolderProblem> {
    let owner = owner(folder).map_err(|error| windows_reason(&error))?;
    let dacl = dacl(folder).map_err(|error| windows_reason(&error))?;
    Ok(
        match (is_trusted_owner(&owner), is_expected(&dacl, ENTRIES)) {
            (true, true) => FolderOwner::Rewall,
            (true, false) => FolderOwner::System,
            (false, _) => FolderOwner::Other,
        },
    )
}

/// Lo que es algo que no se ha podido abrir como carpeta: nada, o de otro.
fn unopened(problem: FolderProblem) -> Result<FolderOwner, ProbeReason> {
    match problem {
        FolderProblem::Unavailable { reason } => match reason {
            ProbeReason::NotFound => Ok(FolderOwner::Missing),
            // En la de ReWALL siempre entran los administradores, y ningún usuario puede tener un oplock.
            ProbeReason::Oplock => Ok(FolderOwner::Other),
            denied if denied == ProbeReason::Windows(win32_error(ERROR_ACCESS_DENIED)) => {
                Ok(FolderOwner::Other)
            }
            reason => Err(reason),
        },
        FolderProblem::NotAFolder
        | FolderProblem::ForeignOwner
        | FolderProblem::OtherPermissions => Ok(FolderOwner::Other),
    }
}

/// Una carpeta que puede ser de ReWALL, abierta para borrar lo suyo al desinstalar. Mientras vive no se puede
/// borrar ni cambiar de nombre. Lo de dentro se borra por su handle, abierto relativo al de la carpeta: si la
/// convierten en un enlace (vaciándola y poniéndole un punto de montaje, que eso no lo impide tenerla abierta),
/// Windows no lo sigue desde un handle que ya tiene, y no se borra nada de fuera (F-b67d5bcbe4).
pub struct HeldFolder {
    path: PathBuf,
    folder: files::OwnedHandle,
}

impl HeldFolder {
    /// `None` si no hay nada, o no es una carpeta de verdad en la que se pueda entrar.
    pub fn open(path: &Path) -> Result<Option<Self>, ProbeReason> {
        let access = FILE_ACCESS_RIGHTS(ACCESS.0 | DELETE.0);
        let result = split(path).and_then(|(parent, name)| {
            let parent = parent.open_no_follow(FILE_READ_ATTRIBUTES, Want::Any)?;
            check_case_insensitive(parent.file())?;
            let folder = existing(parent.file(), &name, access, SHARE)?;
            check_case_insensitive(&folder)?;
            Ok(folder)
        });
        match result {
            Ok(folder) => Ok(Some(Self {
                path: path.to_owned(),
                folder,
            })),
            Err(problem) => unopened(problem).map(|_| None),
        }
    }

    /// De quién es esta, no lo que ahora haya en su ruta.
    pub fn owner(&self) -> Result<FolderOwner, ProbeReason> {
        owner_of(&self.folder).or_else(unopened)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Los nombres de lo que hay en ella, por su handle y no por su ruta: si la convierten en un enlace, siguen
    /// siendo los suyos.
    pub fn for_each_name(&self, each: impl FnMut(&OsStr) -> io::Result<()>) -> io::Result<()> {
        files::for_each_name(&self.folder, each)
    }

    /// Borra el archivo `name` de la carpeta. `false` si no es un archivo, sino una carpeta o un enlace: no se toca.
    pub fn remove_file(&self, name: &str) -> io::Result<bool> {
        if name.contains(['\\', '/', ':']) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let wide: Vec<u16> = name.encode_utf16().collect();
        let access = FILE_ACCESS_RIGHTS(DELETE.0 | FILE_READ_ATTRIBUTES.0);
        let file = open_child(&self.folder, &wide, access, SHARE_ALL).map_err(io_error)?;
        match check_attributes(&file) {
            Ok(attributes) if attributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 => {
                delete_on_close(&file).map_err(io_error)
            }
            Ok(_) | Err(OpenError::Link | OpenError::Offline | OpenError::Reparse(_)) => Ok(false),
            Err(error) => Err(io_error(error)),
        }
    }

    /// Marca la carpeta para borrarla al soltarla. Falla si tiene algo.
    pub fn remove_if_empty(&self) -> io::Result<()> {
        delete_on_close(&self.folder).map(drop).map_err(io_error)
    }
}

/// El error de Windows, con su número.
pub(crate) fn io_error(error: OpenError) -> io::Error {
    let code = match error {
        OpenError::Win32(code) => code,
        OpenError::InUse => ERROR_SHARING_VIOLATION,
        OpenError::NotFound => return io::ErrorKind::NotFound.into(),
        other => return io::Error::other(format!("{other:?}")),
    };
    i32::try_from(code.0).map_or_else(
        |_| io::ErrorKind::Other.into(),
        io::Error::from_raw_os_error,
    )
}

/// Con administrador, y la carpeta de otro usuario, en `tests/admin/historial.rs`.
#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::os::windows::io::AsRawHandle as _;
    use std::process::Command;

    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
    };
    use windows::Win32::System::IO::DeviceIoControl;
    use windows::Win32::System::Ioctl::FSCTL_SET_REPARSE_POINT;

    use super::*;
    use crate::files::tests::TempTree;
    use crate::token::Token;

    fn whoami() -> String {
        Token::of_this_process().and_then(|t| t.user()).unwrap()
    }

    fn open(path: &Path) -> Result<PrivateFolder, FolderProblem> {
        PrivateFolder::for_account(path, Some(&whoami()))
    }

    fn junction(link: &Path, target: &Path) {
        let done = Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("se ejecuta mklink");
        assert!(done.status.success(), "no se crea el enlace");
    }

    /// Deja entrar a otra cuenta, como el Explorador al pulsar «Continuar».
    fn let_in(path: &Path, sid: &str) {
        let done = Command::new("icacls")
            .arg(path)
            .args(["/grant", &format!("*{sid}:(OI)(CI)R")])
            .output()
            .expect("se ejecuta icacls");
        assert!(done.status.success(), "no se cambia la ACL");
    }

    #[test]
    fn se_crea_con_su_acl_y_despues_se_reconoce() {
        let tree = TempTree::new("privada-crear");
        let path = tree.root.join("ReWALL");
        let folder = open(&path).expect("se crea");
        assert_eq!(folder.path(), path);
        assert_eq!(owner(&folder._open).unwrap(), whoami());
        let expected = format!("D:P{ENTRIES}(A;OICI;FA;;;{})", whoami());
        assert_eq!(dacl(&folder._open).unwrap(), expected);
        // Lo de dentro lo hereda.
        fs::write(path.join("dentro"), b"x").expect("se escribe dentro");

        // Mientras está abierta, nadie la quita ni la cambia por otra.
        assert!(fs::rename(&path, tree.root.join("otra")).is_err());
        assert!(fs::remove_dir_all(&path).is_err() && path.is_dir());
        drop(folder);

        open(&path).expect("se reconoce");
        fs::rename(&path, tree.root.join("otra")).expect("ya no está abierta");
    }

    #[test]
    fn la_que_ya_existe_con_otros_permisos_no_se_usa() {
        let tree = TempTree::new("privada-acl");
        // Con lo que hereda, como la que crea cualquiera.
        let inherited = tree.root.join("heredada");
        fs::create_dir(&inherited).unwrap();
        assert_eq!(
            open(&inherited).unwrap_err(),
            FolderProblem::OtherPermissions
        );
        // Con los suyos y uno más.
        let extra = tree.root.join("una-mas");
        drop(open(&extra).expect("se crea"));
        let_in(&extra, "S-1-1-0");
        assert_eq!(open(&extra).unwrap_err(), FolderProblem::OtherPermissions);
    }

    /// Para ReWALL, este usuario es otra cuenta cualquiera.
    #[test]
    fn la_de_otra_cuenta_no_se_usa_ni_se_toca() {
        let tree = TempTree::new("privada-ajena");
        let path = tree.root.join("ReWALL");
        drop(open(&path).expect("la crea el usuario"));
        fs::write(path.join("suyo"), b"x").unwrap();
        if crate::token::is_elevated() {
            return; // Lo que crea un administrador puede ser de Administradores.
        }
        assert_eq!(
            PrivateFolder::open_or_create(&path).unwrap_err(),
            FolderProblem::ForeignOwner
        );
        assert_eq!(folder_owner(&path), Ok(FolderOwner::Other));
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
    }

    #[test]
    fn un_enlace_o_un_archivo_no_se_usan() {
        let tree = TempTree::new("privada-enlace");
        let target = tree.root.join("destino");
        drop(open(&target).expect("se crea"));
        let link = tree.root.join("enlace");
        junction(&link, &target);
        assert_eq!(open(&link).unwrap_err(), FolderProblem::NotAFolder);
        assert_eq!(folder_owner(&link), Ok(FolderOwner::Other));
        // Tampoco si el enlace está en medio.
        let inside = link.join("ReWALL");
        assert_eq!(open(&inside).unwrap_err(), FolderProblem::NotAFolder);
        assert_eq!(fs::read_dir(&target).unwrap().count(), 0);
        fs::remove_dir(&link).unwrap();
        // Y uno que no lleva a ningún sitio: no se crea su destino.
        fs::remove_dir(&target).unwrap();
        fs::create_dir(&target).unwrap();
        junction(&link, &target);
        fs::remove_dir(&target).unwrap();
        assert_eq!(open(&link).unwrap_err(), FolderProblem::NotAFolder);
        assert!(!target.exists());
        fs::remove_dir(&link).unwrap();

        let file = tree.root.join("archivo");
        fs::write(&file, b"x").unwrap();
        assert_eq!(open(&file).unwrap_err(), FolderProblem::NotAFolder);
        assert_eq!(folder_owner(&file), Ok(FolderOwner::Other));
    }

    /// Pone un punto de montaje sobre una carpeta vacía que ya existe: basta con escribir sus atributos, así que
    /// tenerla abierta no lo impide.
    fn mount_over(folder: &Path, target: &Path) {
        let file = OpenOptions::new()
            .access_mode(FILE_WRITE_ATTRIBUTES.0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(folder)
            .expect("se abre para escribir sus atributos");
        let name: Vec<u16> = format!(r"\??\{}", target.display())
            .encode_utf16()
            .collect();
        let bytes = u16::try_from(name.len() * 2).expect("cabe");
        // REPARSE_DATA_BUFFER de un punto de montaje: el destino y un nombre visible vacío, con sus ceros.
        let header = [0, bytes, bytes + 2, 0];
        let words: Vec<u16> = header.into_iter().chain(name).chain([0, 0]).collect();
        let length = u16::try_from(words.len() * 2).expect("cabe");
        let mut data = 0xA000_0003u32.to_le_bytes().to_vec();
        data.extend(
            [length, 0]
                .iter()
                .chain(&words)
                .flat_map(|w| w.to_le_bytes()),
        );
        let size = u32::try_from(data.len()).expect("cabe");
        let mut returned = 0;
        // SAFETY: el handle vive con `file`; `data` es nuestro y se pasa su tamaño; no hay salida.
        unsafe {
            DeviceIoControl(
                HANDLE(file.as_raw_handle()),
                FSCTL_SET_REPARSE_POINT,
                Some(data.as_ptr().cast()),
                size,
                None,
                0,
                Some(&mut returned),
                None,
            )
        }
        .expect("se pone el punto de montaje");
    }

    fn names(held: &HeldFolder) -> Vec<String> {
        let mut names = Vec::new();
        held.for_each_name(|name| {
            names.push(name.to_string_lossy().into_owned());
            Ok(())
        })
        .expect("se enumera");
        names.sort();
        names
    }

    #[test]
    fn retenida_no_se_cambia_y_no_sigue_un_enlace_puesto_despues() {
        let tree = TempTree::new("privada-retenida");
        let path = tree.root.join("ReWALL");
        let outside = tree.root.join("de-otro");
        fs::create_dir(&path).unwrap();
        fs::create_dir(&outside).unwrap();
        let precious = outside.join("history-1.jsonl");
        fs::write(&precious, b"x").unwrap();

        let held = HeldFolder::open(&path).expect("se abre").expect("existe");
        assert!(fs::rename(&path, tree.root.join("otra")).is_err());
        assert!(fs::remove_dir(&path).is_err());
        mount_over(&path, &outside);
        assert!(
            path.join("history-1.jsonl").exists(),
            "la ruta ya lleva fuera"
        );
        assert_eq!(
            names(&held),
            Vec::<String>::new(),
            "los nombres son los suyos, no los de fuera"
        );
        assert!(held.remove_file("history-1.jsonl").is_err());
        assert!(precious.exists());
        // Se quita el enlace, no aquello a lo que lleva.
        held.remove_if_empty().expect("se borra");
        drop(held);
        assert!(!path.exists() && precious.exists());
    }

    #[test]
    fn de_lo_retenido_solo_se_borran_archivos() {
        let tree = TempTree::new("privada-borrar");
        let path = tree.root.join("ReWALL");
        fs::create_dir(&path).unwrap();
        fs::write(path.join("uno"), b"x").unwrap();
        fs::create_dir(path.join("carpeta")).unwrap();
        junction(&path.join("enlace"), &tree.root);
        let held = HeldFolder::open(&path).expect("se abre").expect("existe");
        assert_eq!(names(&held), ["carpeta", "enlace", "uno"]);
        assert!(held.remove_file("uno").expect("se borra"));
        assert!(!held.remove_file("carpeta").expect("no se toca"));
        assert!(!held.remove_file("enlace").expect("no se toca"));
        assert!(held.remove_file("no-hay").is_err());
        assert!(held.remove_file(r"carpeta\uno").is_err());
        assert!(held.remove_if_empty().is_err(), "quedan cosas");
        assert!(path.join("carpeta").is_dir() && !path.join("uno").exists());
        fs::remove_dir(path.join("enlace")).unwrap();
        assert!(matches!(
            HeldFolder::open(&tree.root.join("nada")),
            Ok(None)
        ));
        assert!(matches!(HeldFolder::open(&tree.file), Ok(None)));
    }

    #[test]
    fn solo_dentro_de_una_carpeta_local_que_existe() {
        let tree = TempTree::new("privada-ruta");
        let unavailable = |path: &Path| match open(path).unwrap_err() {
            FolderProblem::Unavailable { reason } => reason,
            other => panic!("{path:?}: {other}"),
        };
        let missing = tree.root.join(r"no-existe\ReWALL");
        assert_eq!(unavailable(&missing), ProbeReason::NotFound);
        assert!(!missing.parent().unwrap().exists());
        let network = Path::new(r"\\192.0.2.1\recurso\ReWALL");
        assert_eq!(unavailable(network), ProbeReason::NotLocalPath);
        assert_eq!(
            unavailable(&tree.root.join("ReWALL:flujo")),
            ProbeReason::BadPathElement
        );
        assert_eq!(folder_owner(&missing), Ok(FolderOwner::Missing));
        assert_eq!(
            folder_owner(&tree.root.join("nada")),
            Ok(FolderOwner::Missing)
        );
    }

    #[test]
    fn la_carpeta_de_datos_de_este_pc() {
        let folder = program_data().expect("está en el registro");
        let variable = std::env::var_os("ProgramData").expect("ProgramData");
        assert!(folder.as_os_str().eq_ignore_ascii_case(&variable));
        assert!(folder.is_dir());
    }
}
