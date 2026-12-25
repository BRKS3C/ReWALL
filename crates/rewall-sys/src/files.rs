//! Rutas de unidades locales, abiertas **sin seguir enlaces**.
//!
//! Las rutas llegan de fuera (condiciones de filtros ajenos, el `appId` de un evento) y pueden
//! ser de red. Consultar una haría que el equipo se conectara a ese servidor y se autenticara
//! con su cuenta (desde el servicio, la del equipo: retransmisión NTLM, `PLANS.md`, "Riesgos").
//! Por eso:
//!
//! 1. Solo se aceptan rutas `X:\…` de una letra de unidad que **no** sea de red
//!    ([`LocalPath::new`], con `GetDriveTypeW`, que mira la letra sin abrir nada); con cualquier
//!    otra (UNC `\\servidor\…`, `\\?\…`, `\\.\…`, relativas, unidades de red o que no existen)
//!    se responde `ProbeError` sin consultarla.
//! 2. La ruta se abre **elemento a elemento**, cada uno relativo al handle del anterior
//!    (`NtCreateFile` con `RootDirectory`), empezando por la raíz `X:\`, y con
//!    `FILE_OPEN_REPARSE_POINT`, que abre el propio elemento aunque sea un enlace
//!    ([`LocalPath::open_no_follow`]). Si un elemento es un punto de reanálisis (enlace
//!    simbólico, *junction*, punto de montaje, archivo de la nube…) o no está entero en el disco,
//!    no se sigue y la respuesta es "no se sabe". Basta un enlace en una carpeta de la ruta que
//!    controle el usuario para llevar a `\\atacante\recurso` (con el Modo de desarrollador, sin
//!    administrador): por eso no vale `FILE_FLAG_OPEN_REPARSE_POINT` en `CreateFileW`, que solo
//!    no sigue el último elemento.
//! 3. Todo se lee desde el handle abierto así (existencia, mayúsculas reales, ruta NT, versión y
//!    firma), y nada vuelve a abrir la ruta. Por eso la ruta NT sale del handle
//!    (`GetFinalPathNameByHandleW`) y no de `FwpmGetAppIdFromFileName0` (`appid.rs`), que la
//!    abriría otra vez por su nombre.
//! 4. Con `FILE_OPEN_NO_RECALL`: abrir un archivo de la nube o de un almacenamiento jerárquico no
//!    trae sus datos antes de que se compruebe que no está entero en el disco.
//! 5. Si se va a leer el contenido del último elemento, se abre sin `FILE_SHARE_WRITE`: nadie
//!    puede cambiarlo mientras ReWALL lo lee (la firma y la versión salen del mismo contenido),
//!    y si alguien ya lo tiene abierto para escribir, la respuesta es "no se sabe"
//!    ([`OpenError::InUse`]).
//! 6. Ninguna carpeta del camino puede distinguir mayúsculas (`FILE_CASE_SENSITIVE_INFO`, que
//!    una cuenta sin administrador puede activar en las suyas): WFP da las rutas en minúsculas,
//!    y en una carpeta así `app.exe` y `App.exe` son dos archivos. La ruta no dice cuál es y la
//!    respuesta es "no se sabe" ([`OpenError::CaseSensitive`]).
//! 7. Con `FILE_COMPLETE_IF_OPLOCKED`: si otro programa tiene un *oplock* sobre el elemento y
//!    abrirlo lo rompe, Windows no espera a que su dueño confirme la ruptura (podría no hacerlo
//!    nunca y colgar a ReWALL); se cierra y la respuesta es "no se sabe" ([`OpenError::Oplock`]).
//!
//! [`read_local_file`] lee así un archivo entero: la copia de `netsh wfp show state` que se
//! pasa a `--state`, cuya ruta puede estar en una carpeta donde escribe otra cuenta.
//!
//! De paso, como los nombres se abren tal cual dentro de su carpeta, `COM1.exe` es el archivo y
//! no el puerto serie, y `..` o `:` (flujos de datos alternativos) no se aceptan.

use std::ffi::{OsStr, OsString};
use std::io;
use std::mem::offset_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

use rewall_model::{FileStamp, ProbeError, ProbeReason, ProbeSubject, UtcTime};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_NO_RECALL,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER,
    ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED, HANDLE, NTSTATUS, OBJ_CASE_INSENSITIVE,
    OBJ_DONT_REPARSE, RtlNtStatusToDosError, STATUS_FILE_IS_A_DIRECTORY, STATUS_NOT_A_DIRECTORY,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OPLOCK_BREAK_IN_PROGRESS, STATUS_REPARSE_POINT_ENCOUNTERED,
    STATUS_REPARSE_POINT_NOT_RESOLVED, STATUS_SHARING_VIOLATION, UNICODE_STRING, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO,
    FILE_CASE_SENSITIVE_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_GENERIC_READ, FILE_ID_BOTH_DIR_INFO, FILE_ID_INFO, FILE_INFO_BY_HANDLE_CLASS,
    FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_MODE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileAttributeTagInfo, FileBasicInfo,
    FileCaseSensitiveInfo, FileDispositionInfo, FileIdBothDirectoryInfo,
    FileIdBothDirectoryRestartInfo, FileIdInfo, FileStandardInfo, GETFINALPATHNAMEBYHANDLE_FLAGS,
    GetDriveTypeW, GetFileInformationByHandleEx, GetFileSizeEx, GetFinalPathNameByHandleW,
    OPEN_EXISTING, ReadFile, SYNCHRONIZE, SetFileInformationByHandle, VOLUME_NAME_DOS,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;
use windows::core::{PCWSTR, PWSTR};

use crate::security::SecurityDescriptor;
use crate::{MAX_NT_PATH, short, win32_error};

// Tipos de unidad de `GetDriveTypeW` (`WinBase.h`). Están en `Win32_System_WindowsProgramming`
// del crate `windows`, que no se activa solo por esto.
const DRIVE_NO_ROOT_DIR: u32 = 1;
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const DRIVE_RAMDISK: u32 = 6;

/// Sin `\\?\`, la API de archivos no admite rutas de `MAX_PATH` (260) caracteres o más.
pub(crate) const MAX_PATH: usize = 260;

/// Bit de las etiquetas de punto de reanálisis que llevan a otro nombre
/// (`IsReparseTagNameSurrogate`): enlaces simbólicos, *junctions* y puntos de montaje.
const REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;

/// Las etiquetas de los archivos de la nube (`IO_REPARSE_TAG_CLOUD`, `_CLOUD_1`…`_CLOUD_F`):
/// `0x9000_001A` con cualquier valor en los bits 12 a 15.
const REPARSE_TAG_CLOUD_MASK: u32 = 0xFFFF_0FFF;
const REPARSE_TAG_CLOUD: u32 = 0x9000_001A;

/// La carpeta distingue mayúsculas (`FILE_CS_FLAG_CASE_SENSITIVE_DIR`, `WinNT.h`). Está en
/// `Win32_System_SystemServices` del crate `windows`, que no se activa solo por esto.
const FILE_CS_FLAG_CASE_SENSITIVE_DIR: u32 = 0x1;

/// La raíz (`C:\` y un cero) de una ruta `X:\…` o `X:/…`; `None` si no es de una letra de
/// unidad.
fn drive_root(path: &[u16]) -> Option<[u16; 4]> {
    let letter = |c: u16| u8::try_from(c).is_ok_and(|b| b.is_ascii_alphabetic());
    match path {
        [d, colon, sep, ..]
            if letter(*d)
                && *colon == u16::from(b':')
                && (*sep == u16::from(b'\\') || *sep == u16::from(b'/')) =>
        {
            Some([*d, u16::from(b':'), u16::from(b'\\'), 0])
        }
        _ => None,
    }
}

/// Por qué no se pudo abrir una ruta sin seguir enlaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenError {
    /// No existe: falta un elemento, o uno de en medio no es una carpeta.
    NotFound,
    /// Un elemento es un enlace (simbólico, *junction* o punto de montaje): no se sigue.
    Link,
    /// Un elemento es un archivo o una carpeta de la nube, o no está entero en el disco: no se
    /// abre lo de detrás, para no descargarlo.
    Offline,
    /// Un elemento es otro tipo de punto de reanálisis (con su etiqueta): no se sigue.
    Reparse(u32),
    /// Otro programa tiene un *oplock* sobre el elemento y abrirlo lo rompe: no se espera a que
    /// su dueño lo suelte.
    Oplock,
    /// Se iba a leer el contenido, pero otro programa tiene el archivo abierto para escribirlo
    /// (o sin dejar leerlo): podría cambiar mientras se lee.
    InUse,
    /// Una carpeta del camino distingue mayúsculas: la ruta (WFP la da en minúsculas) puede ser
    /// la de otro archivo que se llama igual con otras mayúsculas.
    CaseSensitive,
    /// El último elemento es una carpeta y se pedía un archivo.
    IsDirectory,
    /// Un elemento no es un nombre que se pueda abrir tal cual: `.`, `..` o con `:`.
    BadName,
    /// Ya hay algo con el nombre de lo que se quería crear.
    Exists,
    /// Otro error de Windows (acceso denegado, unidad sin disco…).
    Win32(WIN32_ERROR),
}

impl OpenError {
    /// El error de una función de Windows.
    pub(crate) fn from_windows(error: &windows::core::Error) -> Self {
        Self::Win32(WIN32_ERROR::from_error(error).unwrap_or(WIN32_ERROR(0)))
    }

    /// El motivo, para un [`ProbeError`].
    pub(crate) fn reason(self) -> ProbeReason {
        match self {
            Self::NotFound => ProbeReason::NotFound,
            Self::Link => ProbeReason::Link,
            Self::Offline => ProbeReason::Offline,
            Self::Reparse(tag) => ProbeReason::ReparsePoint { tag },
            Self::Oplock => ProbeReason::Oplock,
            Self::InUse => ProbeReason::InUse,
            Self::CaseSensitive => ProbeReason::CaseSensitive,
            Self::IsDirectory => ProbeReason::FolderNotProgram,
            Self::BadName => ProbeReason::BadPathElement,
            Self::Exists => ProbeReason::Windows(win32_error(ERROR_ALREADY_EXISTS)),
            Self::Win32(code) => ProbeReason::Windows(win32_error(code)),
        }
    }
}

/// Qué se espera del último elemento.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Want {
    /// Un archivo o una carpeta.
    Any,
    /// Un archivo: una carpeta da [`OpenError::IsDirectory`].
    File,
}

/// Los elementos de los que solo se miran los atributos se abren compartidos del todo: otros
/// programas pueden leerlos, escribirlos, renombrarlos y borrarlos mientras ReWALL los mira. No
/// hace falta impedirlo, porque nada vuelve a abrir la ruta por su nombre: lo que se lee, se lee
/// del handle.
pub(crate) const SHARE_ALL: FILE_SHARE_MODE =
    FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0 | FILE_SHARE_DELETE.0);

/// Un elemento cuyo contenido se va a leer se abre sin `FILE_SHARE_WRITE`: mientras ReWALL lo
/// tiene abierto nadie puede escribirlo, y si alguien ya lo tenía abierto para escribir (o con
/// una sección con escritura), Windows no lo abre (`STATUS_SHARING_VIOLATION`). Así la firma y
/// la versión, que se leen una detrás de otra, salen del mismo contenido. Renombrarlo o borrarlo
/// no cambia lo que se lee del handle, así que eso sí se deja.
const SHARE_NO_WRITE: FILE_SHARE_MODE = FILE_SHARE_MODE(FILE_SHARE_READ.0 | FILE_SHARE_DELETE.0);

/// Cómo se comparte un elemento abierto con `access`: sin escritura si se lee su contenido.
fn share_for(access: FILE_ACCESS_RIGHTS) -> FILE_SHARE_MODE {
    if access.0 & FILE_READ_DATA.0 != 0 {
        SHARE_NO_WRITE
    } else {
        SHARE_ALL
    }
}

/// Una ruta normal de una unidad local, ya comprobada: `X:\…` de una letra que no es de red,
/// sin ceros dentro y de menos de [`MAX_PATH`] caracteres. Es lo único que este crate abre
/// (contrato de `SystemProbe`: nunca se toca la red).
pub(crate) struct LocalPath {
    /// La ruta en UTF-16, terminada en cero.
    wide: Vec<u16>,
}

impl LocalPath {
    /// Comprueba la ruta sin abrir nada (solo `GetDriveTypeW` sobre su letra). `what` es lo que
    /// se quería comprobar, para el error.
    pub(crate) fn new(path: &Path, what: &ProbeSubject) -> Result<Self, ProbeError> {
        let fail = |reason: ProbeReason| ProbeError {
            what: what.clone(),
            reason,
        };
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        let Some(root) = drive_root(&wide) else {
            return Err(fail(ProbeReason::NotLocalPath));
        };
        if wide.contains(&0) {
            return Err(fail(ProbeReason::NulInPath));
        }
        if wide.len() >= MAX_PATH {
            return Err(fail(ProbeReason::PathTooLong));
        }
        // SAFETY: `root` es `X:\` terminado en cero y vive durante la llamada. GetDriveTypeW mira
        // la letra de unidad sin abrir nada en ella.
        match unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } {
            DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_CDROM | DRIVE_RAMDISK => {}
            DRIVE_REMOTE => return Err(fail(ProbeReason::NetworkDrive)),
            DRIVE_NO_ROOT_DIR => return Err(fail(ProbeReason::NoSuchDrive)),
            drive_type => return Err(fail(ProbeReason::UnknownDriveType { drive_type })),
        }
        wide.push(0);
        Ok(Self { wide })
    }

    /// La ruta para la API de Windows, solo para nombrarla (la firma la pide junto al handle).
    /// Vale mientras viva `self`.
    pub(crate) fn as_pcwstr(&self) -> PCWSTR {
        PCWSTR(self.wide.as_ptr())
    }

    /// Los elementos detrás de la raíz `X:\`, sin los vacíos (`\\` o una barra al final).
    /// [`OpenError::BadName`] si alguno es `.` o `..` (Win32 los resolvería como texto) o lleva
    /// `:` (sería un flujo de datos alternativo).
    fn components(&self) -> Result<Vec<&[u16]>, OpenError> {
        let path = self
            .wide
            .get(3..self.wide.len().saturating_sub(1))
            .unwrap_or(&[]);
        let is_separator = |c: &u16| *c == u16::from(b'\\') || *c == u16::from(b'/');
        let mut components = Vec::new();
        for name in path.split(is_separator).filter(|name| !name.is_empty()) {
            let dots = name.iter().all(|&c| c == u16::from(b'.'));
            if (dots && name.len() <= 2) || name.contains(&u16::from(b':')) {
                return Err(OpenError::BadName);
            }
            components.push(name);
        }
        Ok(components)
    }

    /// El nombre del último elemento (`Programa.EXE`), si lo hay.
    pub(crate) fn file_name(&self) -> Option<Vec<u16>> {
        self.components().ok()?.last().map(|name| name.to_vec())
    }

    /// La ruta de `names` dentro de la carpeta del último elemento, terminada en cero
    /// (`C:\carpeta\es-ES\Programa.EXE.mui`). Solo para nombrar un archivo que ya está abierto: no
    /// se abre.
    pub(crate) fn sibling(&self, names: &[&[u16]]) -> Vec<u16> {
        let path = &self.wide[..self.wide.len().saturating_sub(1)];
        let is_separator = |c: &u16| *c == u16::from(b'\\') || *c == u16::from(b'/');
        let folder = path
            .iter()
            .rposition(is_separator)
            .map_or(path, |at| &path[..at]);
        let mut out = folder.to_vec();
        for name in names {
            out.push(u16::from(b'\\'));
            out.extend_from_slice(name);
        }
        out.push(0);
        out
    }

    /// Abre la ruta sin seguir enlaces (ver la cabecera del módulo): la raíz con `CreateFileW` y
    /// cada elemento relativo al anterior. `access` es lo que se pide para el último elemento;
    /// las carpetas de en medio solo se abren para leer sus atributos.
    pub(crate) fn open_no_follow(
        &self,
        access: FILE_ACCESS_RIGHTS,
        want: Want,
    ) -> Result<OpenedPath, OpenError> {
        let components = self.components()?;
        let root = open_root(&self.wide[..3])?;
        check_attributes(&root)?;
        if components.is_empty() {
            return match want {
                Want::File => Err(OpenError::IsDirectory),
                Want::Any => Ok(OpenedPath {
                    dirs: Vec::new(),
                    file: root,
                }),
            };
        }
        let mut opened = open_in(&root, &components, access, want)?;
        opened.dirs.insert(0, root);
        Ok(opened)
    }
}

/// La raíz `X:\` de una unidad local, para abrir lo demás relativo a ella. Con
/// `FILE_FLAG_OPEN_REPARSE_POINT`, por si la raíz fuera un punto de reanálisis, y
/// `FILE_FLAG_OPEN_NO_RECALL`.
fn open_root(root: &[u16]) -> Result<OwnedHandle, OpenError> {
    let mut wide = root.to_vec();
    wide.push(0);
    // SAFETY: `wide` es `X:\` terminado en cero y vive durante la llamada; sin atributos de
    // seguridad ni plantilla. El handle que devuelve pasa a `OwnedHandle`, que lo cierra.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0,
            SHARE_ALL,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL,
            None,
        )
    };
    match handle {
        Ok(handle) => Ok(OwnedHandle(handle)),
        Err(e) => Err(OpenError::from_windows(&e)),
    }
}

/// Abre `names` dentro de la carpeta `folder`, sin seguir enlaces: cada elemento relativo al
/// anterior. Las carpetas de en medio pasan a [`OpenedPath::dirs`] (sin `folder`) y solo se
/// abren para leer sus atributos; el último elemento, con `access` (sin dejar que otros lo
/// escriban si se lee su contenido, [`share_for`]).
pub(crate) fn open_in(
    folder: &OwnedHandle,
    names: &[&[u16]],
    access: FILE_ACCESS_RIGHTS,
    want: Want,
) -> Result<OpenedPath, OpenError> {
    let Some((last, middle)) = names.split_last() else {
        return Err(OpenError::BadName);
    };
    let mut dirs: Vec<OwnedHandle> = Vec::with_capacity(middle.len());
    // Cada carpeta en la que se busca un nombre, antes de buscarlo.
    check_case_insensitive(folder)?;
    for name in middle {
        let parent = dirs.last().unwrap_or(folder);
        let dir = open_child(parent, name, FILE_READ_ATTRIBUTES, SHARE_ALL)?;
        // Un archivo en medio de la ruta: lo de detrás no existe.
        if check_attributes(&dir)? & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            return Err(OpenError::NotFound);
        }
        check_case_insensitive(&dir)?;
        dirs.push(dir);
    }
    let parent = dirs.last().unwrap_or(folder);
    // Primero se mira si es un enlace y después si es una carpeta.
    let file = open_child(
        parent,
        last,
        access | FILE_READ_ATTRIBUTES,
        share_for(access),
    )?;
    let attributes = check_attributes(&file)?;
    if want == Want::File && attributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0 {
        return Err(OpenError::IsDirectory);
    }
    Ok(OpenedPath { dirs, file })
}

/// Abre el elemento `name` de la carpeta `parent`, sin seguir un enlace aunque lo sea
/// (`FILE_OPEN_REPARSE_POINT`), sin traer sus datos si no están en el disco
/// (`FILE_OPEN_NO_RECALL`), sin esperar al dueño de un oplock (`FILE_COMPLETE_IF_OPLOCKED`) y
/// sin distinguir mayúsculas, como Win32.
///
/// Sin `FILE_DIRECTORY_FILE` ni `FILE_NON_DIRECTORY_FILE`: Windows no acepta
/// `FILE_OPEN_NO_RECALL` con el primero (`STATUS_INVALID_PARAMETER`), así que el tipo se mira
/// después, en sus atributos.
pub(crate) fn open_child(
    parent: &OwnedHandle,
    name: &[u16],
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
) -> Result<OwnedHandle, OpenError> {
    let options = FILE_OPEN_NO_RECALL | FILE_COMPLETE_IF_OPLOCKED;
    child(parent, name, access, share, FILE_OPEN, options, None)
}

/// Crea la carpeta `name` dentro de `parent` con esa seguridad, todo a la vez: no hay un momento en el que
/// tenga los permisos que heredaría. `None` si ya hay algo con ese nombre, también un enlace.
pub(crate) fn create_folder(
    parent: &OwnedHandle,
    name: &[u16],
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    security: &SecurityDescriptor,
) -> Result<Option<OwnedHandle>, OpenError> {
    let options = FILE_DIRECTORY_FILE;
    match child(
        parent,
        name,
        access,
        share,
        FILE_CREATE,
        options,
        Some(security),
    ) {
        Ok(folder) => Ok(Some(folder)),
        Err(OpenError::Exists) => Ok(None),
        Err(error) => Err(error),
    }
}

/// `NtCreateFile` sobre el elemento `name` de `parent`, sin seguir un enlace aunque lo sea.
pub(crate) fn child(
    parent: &OwnedHandle,
    name: &[u16],
    access: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    security: Option<&SecurityDescriptor>,
) -> Result<OwnedHandle, OpenError> {
    // Un elemento de una ruta de menos de MAX_PATH caracteres siempre cabe en un UNICODE_STRING.
    let bytes = u16::try_from(name.len() * 2).map_err(|_| OpenError::BadName)?;
    let object_name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        // NtCreateFile no escribe en el nombre: el `*mut` es solo el tipo del campo.
        Buffer: PWSTR(name.as_ptr().cast_mut()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(std::mem::size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(u32::MAX),
        RootDirectory: parent.raw(),
        ObjectName: &object_name,
        // `OBJ_DONT_REPARSE`: ningún punto de reanálisis por el camino, tampoco uno puesto en
        // `parent` después de comprobarlo (`F-cb38444509`). El propio elemento, si es uno, se abre
        // igual por `FILE_OPEN_REPARSE_POINT`.
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: security.map_or(std::ptr::null(), SecurityDescriptor::as_ptr),
        ..OBJECT_ATTRIBUTES::default()
    };
    let mut handle = HANDLE::default();
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` e `io_status` son nuestros; `attributes` apunta a `object_name`, que apunta
    // a `name` con su longitud en bytes, y a `security`, si lo hay, y todo vive durante la llamada;
    // `parent` es una carpeta abierta. Sin tamaño inicial ni atributos extendidos. Si falla, Windows
    // no deja ningún handle; si no, pasa enseguida a `OwnedHandle`, que lo cierra.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut io_status,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            share,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    if status.is_ok() && !handle.is_invalid() {
        let handle = OwnedHandle(handle);
        // Un código de éxito, pero el oplock de otro programa se está rompiendo: leer del handle
        // podría quedarse esperando a su dueño. Se cierra (al soltar `handle`) y no se sabe.
        if status == STATUS_OPLOCK_BREAK_IN_PROGRESS {
            return Err(OpenError::Oplock);
        }
        return Ok(handle);
    }
    Err(open_status(status))
}

/// Lo que significa el `NTSTATUS` de un `NtCreateFile` que falló.
fn open_status(status: NTSTATUS) -> OpenError {
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NOT_A_DIRECTORY => {
            OpenError::NotFound
        }
        STATUS_FILE_IS_A_DIRECTORY => OpenError::IsDirectory,
        STATUS_SHARING_VIOLATION => OpenError::InUse,
        STATUS_OBJECT_NAME_COLLISION => OpenError::Exists,
        // La carpeta comprobada se ha convertido en enlace. Sin `OBJ_DONT_REPARSE`, Windows 11
        // tampoco lo seguía (`STATUS_REPARSE_POINT_NOT_RESOLVED`), pero no se cuenta con ello.
        STATUS_REPARSE_POINT_ENCOUNTERED | STATUS_REPARSE_POINT_NOT_RESOLVED => OpenError::Link,
        // SAFETY: sin punteros; convierte un número en otro.
        other => OpenError::Win32(WIN32_ERROR(unsafe { RtlNtStatusToDosError(other) })),
    }
}

/// Los atributos de un elemento recién abierto, si se puede seguir con él: ni punto de
/// reanálisis ni fuera del disco ([`reparse_policy`]).
pub(crate) fn check_attributes(handle: &OwnedHandle) -> Result<u32, OpenError> {
    let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: el handle es válido mientras viva `handle`; `info` es nuestra y se pasa su tamaño.
    unsafe {
        GetFileInformationByHandleEx(
            handle.raw(),
            FileAttributeTagInfo,
            std::ptr::from_mut(&mut info).cast(),
            u32::try_from(std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>()).unwrap_or(0),
        )
    }
    .map_err(|e| OpenError::from_windows(&e))?;
    reparse_policy(info.FileAttributes, info.ReparseTag)?;
    Ok(info.FileAttributes)
}

/// Falla si la carpeta distingue mayúsculas ([`case_policy`]). Un sistema de archivos que no tiene
/// carpetas así (FAT, exFAT, CDFS…) no sabe responder: entonces no la distingue, y cualquier otro
/// error es "no se sabe".
pub(crate) fn check_case_insensitive(folder: &OwnedHandle) -> Result<(), OpenError> {
    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    // SAFETY: el handle es válido mientras viva `folder`; `info` es nuestra y se pasa su tamaño.
    let result = unsafe {
        GetFileInformationByHandleEx(
            folder.raw(),
            FileCaseSensitiveInfo,
            std::ptr::from_mut(&mut info).cast(),
            u32::try_from(std::mem::size_of::<FILE_CASE_SENSITIVE_INFO>()).unwrap_or(0),
        )
    };
    match result {
        Ok(()) => case_policy(info.Flags),
        Err(e) => match WIN32_ERROR::from_error(&e) {
            Some(ERROR_INVALID_PARAMETER | ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION) => Ok(()),
            code => Err(OpenError::Win32(code.unwrap_or(WIN32_ERROR(0)))),
        },
    }
}

/// Se busca un nombre en una carpeta solo si no distingue mayúsculas.
fn case_policy(flags: u32) -> Result<(), OpenError> {
    if flags & FILE_CS_FLAG_CASE_SENSITIVE_DIR != 0 {
        Err(OpenError::CaseSensitive)
    } else {
        Ok(())
    }
}

/// Se sigue con un elemento solo si no es un punto de reanálisis y está entero en el disco.
fn reparse_policy(attributes: u32, tag: u32) -> Result<(), OpenError> {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 {
        return Err(if tag & REPARSE_TAG_NAME_SURROGATE != 0 {
            OpenError::Link
        } else if tag & REPARSE_TAG_CLOUD_MASK == REPARSE_TAG_CLOUD {
            OpenError::Offline
        } else {
            OpenError::Reparse(tag)
        });
    }
    let offline = FILE_ATTRIBUTE_OFFLINE.0
        | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
        | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
    if attributes & offline != 0 {
        return Err(OpenError::Offline);
    }
    Ok(())
}

/// Una ruta abierta sin seguir enlaces: sus carpetas, de la raíz a la del último elemento, y el
/// último elemento.
pub(crate) struct OpenedPath {
    dirs: Vec<OwnedHandle>,
    file: OwnedHandle,
}

impl OpenedPath {
    /// El último elemento.
    pub(crate) fn file(&self) -> &OwnedHandle {
        &self.file
    }

    /// Se queda solo con el último elemento, sin las carpetas del camino, en un handle que se puede usar
    /// desde cualquier hilo.
    pub(crate) fn into_file(self) -> std::os::windows::io::OwnedHandle {
        self.file.into()
    }

    /// La carpeta del último elemento; `None` si el último elemento es la raíz.
    pub(crate) fn folder(&self) -> Option<&OwnedHandle> {
        self.dirs.last()
    }
}

/// Un handle de archivo propio, que se cierra con `CloseHandle` al soltarlo.
pub(crate) struct OwnedHandle(HANDLE);

impl OwnedHandle {
    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl AsRawHandle for OwnedHandle {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.0.0
    }
}

impl From<OwnedHandle> for std::os::windows::io::OwnedHandle {
    fn from(handle: OwnedHandle) -> Self {
        let handle = std::mem::ManuallyDrop::new(handle);
        // SAFETY: el handle es válido y `handle` ya no lo cierra: su único dueño es el que se devuelve.
        unsafe { FromRawHandle::from_raw_handle(handle.raw().0) }
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: el handle es válido (lo dio CreateFileW o NtCreateFile) y solo se cierra aquí,
        // una vez.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

/// Un `ProbeError` con el motivo de un [`OpenError`].
pub(crate) fn probe_error(what: ProbeSubject, error: OpenError) -> ProbeError {
    ProbeError {
        what,
        reason: error.reason(),
    }
}

/// ¿Existe este archivo o esta carpeta? Solo rutas de unidades locales, abiertas sin seguir
/// enlaces: si la ruta pasa por uno, no se sabe.
pub(crate) fn file_exists(path: &Path) -> Result<bool, ProbeError> {
    let what = ProbeSubject::Exists {
        path: short(&path.to_string_lossy()),
    };
    let local = LocalPath::new(path, &what)?;
    match local.open_no_follow(FILE_READ_ATTRIBUTES, Want::Any) {
        Ok(_) => Ok(true),
        Err(OpenError::NotFound) => Ok(false),
        // Un enlace, acceso denegado, unidad sin disco…: no se sabe.
        Err(error) => Err(probe_error(what, error)),
    }
}

/// Con qué archivo está la ruta ([`FileStamp`]), sin leerlo: se abre sin seguir enlaces y solo para mirar sus
/// atributos, así que nadie que lo tenga abierto lo impide.
pub(crate) fn file_stamp(path: &Path) -> Result<Option<FileStamp>, ProbeError> {
    let what = ProbeSubject::Identity {
        path: short(&path.to_string_lossy()),
    };
    let local = LocalPath::new(path, &what)?;
    let opened = match local.open_no_follow(FILE_READ_ATTRIBUTES, Want::File) {
        Ok(opened) => opened,
        Err(OpenError::NotFound) => return Ok(None),
        Err(error) => return Err(probe_error(what, error)),
    };
    match stamp_of(opened.file()) {
        Ok(stamp) => Ok(Some(stamp)),
        Err(error) => Err(probe_error(what, OpenError::from_windows(&error))),
    }
}

fn stamp_of(file: &OwnedHandle) -> windows::core::Result<FileStamp> {
    let mut basic = FILE_BASIC_INFO::default();
    query(file, FileBasicInfo, &mut basic)?;
    let mut standard = FILE_STANDARD_INFO::default();
    query(file, FileStandardInfo, &mut standard)?;
    // Hay sistemas de archivos sin identificador: quedan las horas y el tamaño.
    let mut id = FILE_ID_INFO::default();
    if query(file, FileIdInfo, &mut id).is_err() {
        id = FILE_ID_INFO::default();
    }
    let time = |ticks: i64| UtcTime::from_filetime(u64::try_from(ticks).unwrap_or(0));
    Ok(FileStamp {
        volume: id.VolumeSerialNumber,
        id: u128::from_le_bytes(id.FileId.Identifier),
        size: u64::try_from(standard.EndOfFile).unwrap_or(0),
        created: time(basic.CreationTime),
        changed: time(basic.ChangeTime),
    })
}

/// `GetFileInformationByHandleEx` de la clase `class`, cuyo resultado es un `T`.
fn query<T>(
    file: &OwnedHandle,
    class: FILE_INFO_BY_HANDLE_CLASS,
    value: &mut T,
) -> windows::core::Result<()> {
    let size = u32::try_from(std::mem::size_of::<T>()).unwrap_or(0);
    // SAFETY: el handle es válido mientras viva `file`; `value` es nuestro, del tipo que pide `class` (lo
    // eligen juntos las tres llamadas de `stamp_of`), y se pasa su tamaño.
    unsafe {
        GetFileInformationByHandleEx(file.raw(), class, std::ptr::from_mut(value).cast(), size)
    }
}

/// Borra de la carpeta `folder` los archivos `names` y, si se queda vacía, ella. **Sin seguir enlaces**: es para
/// lo que ReWALL guarda en el perfil de cada usuario, donde manda él, y lo borra un administrador. Cada archivo
/// se borra por su handle: si es un enlace, se borra el enlace y no aquello a lo que lleva. `true` si se borró
/// algo; sin la carpeta, `false`.
pub(crate) fn remove_from_folder(folder: &Path, names: &[&str]) -> Result<bool, ProbeError> {
    let what = ProbeSubject::Exists {
        path: short(&folder.to_string_lossy()),
    };
    let local = LocalPath::new(folder, &what)?;
    let access = FILE_ACCESS_RIGHTS(DELETE.0 | FILE_READ_ATTRIBUTES.0);
    let opened = match local.open_no_follow(access, Want::Any) {
        Ok(opened) => opened,
        Err(OpenError::NotFound) => return Ok(false),
        Err(error) => return Err(probe_error(what, error)),
    };
    let fail = |error: OpenError| probe_error(what.clone(), error);
    let directory = check_attributes(opened.file()).map_err(fail)?;
    if directory & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
        return Ok(false);
    }
    check_case_insensitive(opened.file()).map_err(fail)?;
    let mut removed = false;
    for name in names {
        let wide: Vec<u16> = name.encode_utf16().collect();
        // Lo que no esté o no se deje borrar (en uso, de solo lectura, una carpeta con algo) se queda, y no
        // impide seguir con lo demás.
        if let Ok(file) = open_child(opened.file(), &wide, access, SHARE_ALL) {
            removed |= delete_on_close(&file).unwrap_or(false);
        }
    }
    // La carpeta, solo si se ha quedado vacía: con algo de otro, Windows no la borra y se queda.
    let emptied = delete_on_close(opened.file()).unwrap_or(false);
    Ok(removed || emptied)
}

/// Con lo que se piden de una vez los nombres de una carpeta: cabe de sobra la entrada más larga.
const DIRECTORY_CHUNK: usize = 64 * 1024;

/// Los nombres de lo que hay en una carpeta abierta con `FILE_LIST_DIRECTORY`, sin `.` ni `..`. Salen de su handle,
/// no de su ruta.
pub(crate) fn for_each_name(
    folder: &OwnedHandle,
    mut each: impl FnMut(&OsStr) -> io::Result<()>,
) -> io::Result<()> {
    // En palabras de 8 bytes, por la alineación de `FILE_ID_BOTH_DIR_INFO`.
    let mut buffer = vec![0u64; DIRECTORY_CHUNK / 8];
    let size = u32::try_from(DIRECTORY_CHUNK).unwrap_or(0);
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        // SAFETY: el handle es válido mientras viva `folder`; `buffer` es nuestro, está alineado a 8 y se pasa su
        // tamaño en bytes.
        let read = unsafe {
            GetFileInformationByHandleEx(folder.raw(), class, buffer.as_mut_ptr().cast(), size)
        };
        if let Err(error) = read {
            return match WIN32_ERROR::from_error(&error) {
                Some(ERROR_NO_MORE_FILES) => Ok(()),
                code => {
                    let code = code.and_then(|code| i32::try_from(code.0).ok());
                    Err(io::Error::from_raw_os_error(code.unwrap_or(-1)))
                }
            };
        }
        class = FileIdBothDirectoryInfo;
        let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
        for name in directory_names(&bytes) {
            each(&name)?;
        }
    }
}

/// Los nombres de una tanda de `FILE_ID_BOTH_DIR_INFO`. Un desplazamiento o un largo que no quepa la termina.
fn directory_names(bytes: &[u8]) -> Vec<OsString> {
    let mut names = Vec::new();
    let mut entry = bytes;
    loop {
        let field = |at: usize| {
            let value = entry.get(at..at + 4)?.try_into().ok()?;
            usize::try_from(u32::from_ne_bytes(value)).ok()
        };
        let next = field(offset_of!(FILE_ID_BOTH_DIR_INFO, NextEntryOffset));
        let length = field(offset_of!(FILE_ID_BOTH_DIR_INFO, FileNameLength));
        let start = offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
        let name = length.and_then(|length| entry.get(start..start.checked_add(length)?));
        let Some(name) = name else { break };
        let name: Vec<u16> = name
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&unit| u16::from_ne_bytes(unit))
            .collect();
        let dot = u16::from(b'.');
        if name != [dot] && name != [dot, dot] {
            names.push(OsString::from_wide(&name));
        }
        match next
            .filter(|&next| next > 0)
            .and_then(|next| entry.get(next..))
        {
            Some(rest) => entry = rest,
            None => break,
        }
    }
    names
}

/// Marca para borrar al cerrarlo lo que se abrió, que no sea una carpeta con algo dentro.
pub(crate) fn delete_on_close(handle: &impl AsRawHandle) -> Result<bool, OpenError> {
    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: el handle es válido mientras viva `handle` y se abrió con `DELETE`; `info` es nuestra y se pasa
    // su tamaño.
    unsafe {
        SetFileInformationByHandle(
            HANDLE(handle.as_raw_handle()),
            FileDispositionInfo,
            std::ptr::from_ref(&info).cast(),
            u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>()).unwrap_or(0),
        )
    }
    .map_err(|error| OpenError::from_windows(&error))?;
    Ok(true)
}

/// De cuánto en cuánto se lee un archivo entero ([`read_local_file`]).
const READ_CHUNK: usize = 256 * 1024;

/// Lee entero un archivo de una unidad local con las reglas de este módulo: solo rutas `X:\…` de
/// una unidad que no es de red, sin seguir enlaces, sin esperar al dueño de un oplock y sin que
/// nadie pueda escribirlo mientras se lee. Es para la copia de `netsh wfp show state` que se pasa
/// a `--state` (hallazgos `X-e3ce282cb3` y `X-ed8fda0091`): un enlace simbólico en una carpeta
/// donde escribe otra cuenta llevaría a `\\atacante\recurso`, y Windows se autenticaría ante él
/// con la cuenta de quien ejecuta `rewall`. Una ruta relativa no se acepta: quien llama la
/// completa antes.
///
/// Si ocupa más de `max` bytes, no se lee; si crece mientras se lee (no debería, porque nadie
/// puede escribirlo), se deja de leer al pasar de `max`.
pub fn read_local_file(path: &Path, max: u64) -> Result<Vec<u8>, ProbeError> {
    let what = ProbeSubject::Contents {
        path: short(&path.to_string_lossy()),
    };
    let fail = |reason: ProbeReason| ProbeError {
        what: what.clone(),
        reason,
    };
    let too_large = |size: u64| fail(ProbeReason::TooLarge { size, max });
    let local = LocalPath::new(path, &what)?;
    let opened = match local.open_no_follow(FILE_GENERIC_READ, Want::File) {
        Ok(opened) => opened,
        Err(OpenError::IsDirectory) => return Err(fail(ProbeReason::FolderNotFile)),
        Err(error) => return Err(fail(error.reason())),
    };
    let file = opened.file();
    let mut size = 0i64;
    // SAFETY: el handle es válido mientras viva `opened`; `size` es nuestro.
    unsafe { GetFileSizeEx(file.raw(), &mut size) }.map_err(|e| fail(windows_reason(&e)))?;
    let size = u64::try_from(size).unwrap_or(u64::MAX);
    if size > max {
        return Err(too_large(size));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    let mut chunk = vec![0u8; READ_CHUNK];
    loop {
        let mut read = 0u32;
        // SAFETY: el handle es válido mientras viva `opened` y se abrió para E/S síncrona
        // (`FILE_SYNCHRONOUS_IO_NONALERT`), así que va sin OVERLAPPED; el crate pasa el puntero
        // y la longitud de `chunk`, que es nuestro, y Windows escribe como mucho eso y dice
        // cuánto en `read`.
        unsafe {
            ReadFile(
                file.raw(),
                Some(chunk.as_mut_slice()),
                Some(&mut read),
                None,
            )
        }
        .map_err(|e| fail(windows_reason(&e)))?;
        let read = usize::try_from(read).unwrap_or(usize::MAX);
        let Some(part) = chunk.get(..read) else {
            return Err(fail(ProbeReason::ReadOverflow));
        };
        if part.is_empty() {
            return Ok(bytes);
        }
        bytes.extend_from_slice(part);
        let total = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if total > max {
            return Err(too_large(total));
        }
    }
}

/// Un error de la API de Windows, con su número si es de Win32.
pub(crate) fn windows_reason(error: &windows::core::Error) -> ProbeReason {
    WIN32_ERROR::from_error(error).map_or_else(
        || ProbeReason::windows_message(error.message()),
        |code| ProbeReason::Windows(win32_error(code)),
    )
}

/// La misma ruta con sus mayúsculas reales (WFP la da en minúsculas), si es de una unidad local
/// y existe. `None` si no se puede saber: ruta de red, no existe, acceso denegado, pasa por un
/// enlace o la ruta final es distinta de la pedida (un nombre corto `PROGRA~1`), porque entonces
/// no serían las mayúsculas de la misma ruta.
///
/// Se abre sin seguir enlaces, solo para leer sus atributos, y se pide su nombre normalizado
/// (`GetFinalPathNameByHandleW`) al handle.
pub(crate) fn real_case(path: &Path) -> Option<PathBuf> {
    let local = LocalPath::new(path, &ProbeSubject::AnyExists).ok()?;
    let opened = local.open_no_follow(FILE_READ_ATTRIBUTES, Want::Any).ok()?;
    let final_path = final_path_name(opened.file(), VOLUME_NAME_DOS)?;
    let final_path = strip_verbatim(&final_path)?;
    same_ignoring_case(final_path, &path.to_string_lossy()).then(|| PathBuf::from(final_path))
}

/// El nombre normalizado de un handle: con letra de unidad (`\\?\C:\…`, `VOLUME_NAME_DOS`) o con
/// su dispositivo (`\Device\HarddiskVolume2\…`, `VOLUME_NAME_NT`). El búfer crece una vez si no
/// cabe.
pub(crate) fn final_path_name(
    handle: &OwnedHandle,
    volume: GETFINALPATHNAMEBYHANDLE_FLAGS,
) -> Option<String> {
    let mut buf = vec![0u16; MAX_PATH + 8];
    for _ in 0..2 {
        // SAFETY: el handle es válido mientras viva `handle`; el crate pasa el puntero y la
        // longitud de `buf`, que es nuestro, y Windows escribe como mucho eso.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle.raw(),
                buf.as_mut_slice(),
                // FILE_NAME_NORMALIZED vale 0; se escribe para que se lea qué se pide.
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | volume.0),
            )
        };
        let n = usize::try_from(n).ok()?;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return String::from_utf16(&buf[..n]).ok();
        }
        // No cabe: `n` es lo que hace falta, con el cero. Hasta el máximo de una ruta de NT.
        if n > MAX_NT_PATH + 1 {
            return None;
        }
        buf.resize(n, 0);
    }
    None
}

/// `C:\…` de un `\\?\C:\…`; `None` si no es una ruta con letra de unidad (por ejemplo
/// `\\?\UNC\…`).
fn strip_verbatim(path: &str) -> Option<&str> {
    let rest = path.strip_prefix(r"\\?\")?;
    let wide: Vec<u16> = rest.encode_utf16().take(3).collect();
    drive_root(&wide).map(|_| rest)
}

/// ¿Son el mismo texto sin distinguir mayúsculas (también las que no son ASCII, como `Ñ`)? Las
/// barras `/` cuentan como `\`.
fn same_ignoring_case(a: &str, b: &str) -> bool {
    let fold = |s: &str| -> Vec<char> {
        s.chars()
            .map(|c| if c == '/' { '\\' } else { c })
            .flat_map(char::to_lowercase)
            .collect()
    };
    fold(a) == fold(b)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn root(text: &str) -> Option<String> {
        let wide: Vec<u16> = text.encode_utf16().collect();
        drive_root(&wide).map(|r| String::from_utf16_lossy(&r[..3]))
    }

    #[test]
    fn solo_las_rutas_con_letra_de_unidad_tienen_raiz() {
        assert_eq!(root(r"C:\Windows").as_deref(), Some(r"C:\"));
        assert_eq!(root("d:/x").as_deref(), Some(r"d:\"));
        for path in [
            r"\\servidor\recurso\x.exe",
            r"\\?\C:\Windows",
            r"\\?\UNC\servidor\recurso",
            r"\\.\pipe\x",
            "//servidor/recurso",
            r"\device\mup\servidor\x.exe",
            r"Windows\x.exe",
            "C:",
            "C:x.exe",
            "",
            r"Ñ:\x",
            r"1:\x",
        ] {
            assert_eq!(root(path), None, "{path}");
        }
    }

    #[test]
    fn las_rutas_que_no_son_locales_dan_error_sin_consultarlas() {
        for path in [
            r"\\servidor\recurso\x.exe",
            r"\\?\UNC\servidor\recurso\x.exe",
            "//servidor/recurso/x.exe",
            r"relativa\x.exe",
        ] {
            let err = file_exists(Path::new(path)).unwrap_err();
            assert!(
                err.reason.to_string().contains("rutas de red"),
                "{path}: {err}"
            );
        }
        let err = file_exists(Path::new("C:\\a\0b")).unwrap_err();
        assert!(err.reason.to_string().contains("nulo"), "{err}");
        let long = format!(r"C:\{}", "x".repeat(MAX_PATH));
        let err = file_exists(Path::new(&long)).unwrap_err();
        assert!(err.reason.to_string().contains("larga"), "{err}");
    }

    /// Una carpeta temporal propia con un archivo de nombre en mayúsculas y minúsculas; se borra
    /// al soltarla.
    pub(crate) struct TempTree {
        pub(crate) root: PathBuf,
        pub(crate) file: PathBuf,
    }

    impl TempTree {
        pub(crate) fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "ReWALL-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let dir = root.join("Carpeta Ñandú");
            std::fs::create_dir_all(&dir).expect("se crea la carpeta temporal");
            let file = dir.join("Programa.EXE");
            std::fs::write(&file, b"MZ").expect("se crea el archivo");
            Self { root, file }
        }
    }

    impl Drop for TempTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn junction(link: &Path, target: &Path) {
        let done = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("se ejecuta mklink");
        assert!(done.status.success(), "no se crea el enlace");
    }

    #[test]
    fn borra_los_suyos_y_la_carpeta_si_queda_vacia() {
        let tree = TempTree::new("borrar");
        let folder = tree.root.join("ReWALL");
        assert_eq!(
            remove_from_folder(&folder, &["a.json"]),
            Ok(false),
            "sin carpeta"
        );
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("a.json"), b"x").unwrap();
        std::fs::write(folder.join("b.tmp"), b"x").unwrap();
        assert_eq!(
            remove_from_folder(&folder, &["a.json", "b.tmp", "no.hay"]),
            Ok(true)
        );
        assert!(!folder.exists());

        // Con algo de otro, se queda con ello.
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("a.json"), b"x").unwrap();
        std::fs::write(folder.join("otro.txt"), b"x").unwrap();
        assert_eq!(remove_from_folder(&folder, &["a.json"]), Ok(true));
        assert!(!folder.join("a.json").exists() && folder.join("otro.txt").exists());
    }

    #[test]
    fn lo_que_no_se_deja_borrar_no_para_lo_demas() {
        let tree = TempTree::new("borrar-terco");
        let folder = tree.root.join("ReWALL");
        // Con su nombre, una carpeta con algo dentro: no se puede borrar.
        std::fs::create_dir_all(folder.join("a.json")).unwrap();
        std::fs::write(folder.join("a.json").join("dentro"), b"x").unwrap();
        std::fs::write(folder.join("b.tmp"), b"x").unwrap();
        assert_eq!(remove_from_folder(&folder, &["a.json", "b.tmp"]), Ok(true));
        assert!(!folder.join("b.tmp").exists() && folder.join("a.json").exists());
    }

    /// El usuario manda en su perfil: con un enlace en el camino o en el nombre, un administrador no borra nada
    /// de fuera.
    #[test]
    fn a_traves_de_un_enlace_no_borra_nada_de_fuera() {
        let tree = TempTree::new("borrar-enlace");
        let elsewhere = tree.root.join("de-otro");
        std::fs::create_dir(&elsewhere).unwrap();
        let precious = elsewhere.join("a.json");
        std::fs::write(&precious, b"x").unwrap();
        let folder = tree.root.join("ReWALL");
        junction(&folder, &elsewhere);
        assert!(remove_from_folder(&folder, &["a.json"]).is_err());
        assert!(precious.exists());
        std::fs::remove_dir(&folder).unwrap();

        // El enlace es el archivo: se quita el enlace, no la carpeta a la que lleva.
        std::fs::create_dir(&folder).unwrap();
        junction(&folder.join("a.json"), &elsewhere);
        assert_eq!(remove_from_folder(&folder, &["a.json"]), Ok(true));
        assert!(precious.exists() && !folder.exists());
    }

    /// Hallazgo `F-cb38444509`: la carpeta se comprueba y después se convierte en enlace; lo de
    /// dentro, que se abre relativo a su handle, no puede seguirlo. Aquí, un punto de montaje; el
    /// enlace simbólico, que pide administrador, en `tests/admin/enlace_a_la_red.rs`.
    #[test]
    fn una_carpeta_convertida_en_enlace_tras_comprobarla_no_se_sigue() {
        use crate::test_support::{Link, open_after_linking};

        let tree = TempTree::new("enlace-tardio");
        let target = tree.root.join("de-otro");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("a.json"), b"x").unwrap();
        let folder = tree.root.join("Vacia");
        std::fs::create_dir(&folder).unwrap();
        let result = open_after_linking(&folder, "a.json", Link::Junction(&target));
        assert_eq!(result, Err(ProbeReason::Link));
    }

    #[test]
    fn las_mayusculas_reales_de_un_archivo_que_existe() {
        let tree = TempTree::new("mayusculas");
        let expected = real_case(&tree.file).expect("el archivo existe");
        // Con la ruta en minúsculas (como la da WFP), sale la misma ruta con sus mayúsculas.
        let lower = PathBuf::from(tree.file.to_string_lossy().to_lowercase());
        assert_eq!(real_case(&lower), Some(expected.clone()));
        assert!(
            expected
                .to_string_lossy()
                .ends_with(r"\Carpeta Ñandú\Programa.EXE"),
            "{}",
            expected.display()
        );
        // También con `/` y una carpeta.
        let slashes = PathBuf::from(lower.to_string_lossy().replace('\\', "/"));
        assert_eq!(real_case(&slashes), Some(expected.clone()));
        let dir = PathBuf::from(tree.file.parent().unwrap().to_string_lossy().to_uppercase());
        assert_eq!(real_case(&dir).as_deref(), expected.parent());
    }

    #[test]
    fn sin_mayusculas_reales_si_no_existe_o_no_es_local() {
        let tree = TempTree::new("sin-mayusculas");
        assert_eq!(real_case(&tree.file.with_file_name("no-existe.exe")), None);
        for path in [
            r"\\192.0.2.1\recurso\x.exe",
            r"\\?\C:\Windows",
            r"relativa\x.exe",
        ] {
            assert_eq!(real_case(Path::new(path)), None, "{path}");
        }
    }

    #[test]
    fn la_ruta_final_se_compara_sin_mayusculas_ni_prefijo() {
        assert_eq!(strip_verbatim(r"\\?\C:\Windows"), Some(r"C:\Windows"));
        assert_eq!(strip_verbatim(r"\\?\UNC\servidor\x"), None);
        assert_eq!(strip_verbatim(r"C:\Windows"), None);
        assert!(same_ignoring_case(r"C:\Ñandú\X.exe", "c:/ñandú/x.EXE"));
        assert!(!same_ignoring_case(
            r"C:\Users\a",
            r"C:\Documents and Settings\a"
        ));
        assert!(!same_ignoring_case(r"C:\PROGRA~1", r"C:\Program Files"));
    }

    #[test]
    fn los_puntos_de_reanalisis_no_se_siguen() {
        let reparse = FILE_ATTRIBUTE_REPARSE_POINT.0;
        assert_eq!(reparse_policy(0x20, 0), Ok(()));
        // Enlace simbólico, junction o punto de montaje: llevan a otro nombre.
        for tag in [0xA000_000C, 0xA000_0003, 0xA000_001D] {
            assert_eq!(
                reparse_policy(reparse, tag),
                Err(OpenError::Link),
                "{tag:08X}"
            );
        }
        // Archivos de la nube (OneDrive y otros proveedores): no se descargan.
        for tag in [0x9000_001A, 0x9000_101A, 0x9000_F01A] {
            assert_eq!(
                reparse_policy(reparse, tag),
                Err(OpenError::Offline),
                "{tag:08X}"
            );
        }
        // Cualquier otro punto de reanálisis que se vea tampoco se sigue.
        assert_eq!(
            reparse_policy(reparse, 0x8000_001B),
            Err(OpenError::Reparse(0x8000_001B))
        );
        // Sin estar entero en el disco, aunque no sea un punto de reanálisis.
        for offline in [
            FILE_ATTRIBUTE_OFFLINE.0,
            FILE_ATTRIBUTE_RECALL_ON_OPEN.0,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0,
        ] {
            assert_eq!(reparse_policy(offline, 0), Err(OpenError::Offline));
        }
        assert!(OpenError::Link.reason().to_string().contains("enlace"));
    }

    #[test]
    fn solo_se_impide_escribir_lo_que_se_lee() {
        use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;
        assert_eq!(share_for(FILE_GENERIC_READ), SHARE_NO_WRITE);
        assert_eq!(share_for(FILE_READ_DATA), SHARE_NO_WRITE);
        assert_eq!(share_for(FILE_READ_ATTRIBUTES), SHARE_ALL);
        assert_eq!(SHARE_NO_WRITE.0 & FILE_SHARE_WRITE.0, 0);
        assert!(OpenError::InUse.reason().to_string().contains("escribir"));
    }

    fn local(path: &str) -> LocalPath {
        LocalPath::new(Path::new(path), &ProbeSubject::AnyExists).expect("ruta local")
    }

    #[test]
    fn los_elementos_que_no_son_nombres_no_se_abren() {
        for path in [
            r"C:\Windows\..\Windows\System32",
            r"C:\Windows\.\System32",
            r"C:\Windows\System32\cmd.exe:flujo",
        ] {
            assert_eq!(
                local(path)
                    .open_no_follow(FILE_READ_ATTRIBUTES, Want::Any)
                    .err(),
                Some(OpenError::BadName),
                "{path}"
            );
        }
        // Las barras repetidas o al final no son elementos; `...` sí es un nombre.
        let names = |path: &str| -> Vec<String> {
            local(path)
                .components()
                .unwrap()
                .into_iter()
                .map(String::from_utf16_lossy)
                .collect()
        };
        assert_eq!(names(r"C:\\Windows//System32\"), ["Windows", "System32"]);
        assert_eq!(names(r"C:\a\...\b"), ["a", "...", "b"]);
        assert!(names(r"C:\").is_empty());
        assert_eq!(
            local(r"C:\Windows\System32\cmd.exe").file_name(),
            Some("cmd.exe".encode_utf16().collect())
        );
    }

    #[test]
    fn la_raiz_existe_pero_no_es_un_programa() {
        let root = local(r"C:\");
        assert!(root.open_no_follow(FILE_READ_ATTRIBUTES, Want::Any).is_ok());
        assert_eq!(
            root.open_no_follow(FILE_READ_ATTRIBUTES, Want::File).err(),
            Some(OpenError::IsDirectory)
        );
        assert_eq!(file_exists(Path::new(r"C:\")), Ok(true));
    }

    #[test]
    fn una_carpeta_no_es_un_archivo_y_un_archivo_no_es_una_carpeta() {
        let tree = TempTree::new("tipos");
        let dir = tree.file.parent().unwrap().to_string_lossy().into_owned();
        assert_eq!(
            local(&dir)
                .open_no_follow(FILE_READ_ATTRIBUTES, Want::File)
                .err(),
            Some(OpenError::IsDirectory)
        );
        // Un archivo en medio de la ruta: no existe lo de detrás.
        let inside = format!(r"{}\x.exe", tree.file.display());
        assert_eq!(file_exists(Path::new(&inside)), Ok(false));
    }

    // --- Leer un archivo entero (la copia de `--state`) ------------------------------------

    #[test]
    fn un_archivo_local_se_lee_entero() {
        let tree = TempTree::new("leer");
        let bytes: Vec<u8> = (0..READ_CHUNK * 2 + 7).map(|i| (i % 251) as u8).collect();
        std::fs::write(&tree.file, &bytes).expect("se escribe el archivo");
        let max = u64::try_from(bytes.len()).unwrap();
        assert_eq!(read_local_file(&tree.file, max).as_ref(), Ok(&bytes));
        // Un byte más que el máximo: no se lee.
        let error = read_local_file(&tree.file, max - 1).expect_err("pasa del máximo");
        assert!(error.reason.to_string().contains("bytes"), "{error}");
        // Vacío.
        std::fs::write(&tree.file, b"").expect("se vacía el archivo");
        assert_eq!(read_local_file(&tree.file, max), Ok(Vec::new()));
    }

    #[test]
    fn un_archivo_que_no_es_local_o_no_existe_no_se_lee() {
        let tree = TempTree::new("leer-no");
        let missing = tree.file.with_file_name("no-existe.xml");
        let error = read_local_file(&missing, 1024).expect_err("no existe");
        assert!(error.reason.to_string().contains("no existe"), "{error}");
        let dir = tree.file.parent().unwrap();
        let error = read_local_file(dir, 1024).expect_err("es una carpeta");
        assert!(error.reason.to_string().contains("carpeta"), "{error}");
        for path in [
            r"\\192.0.2.1\recurso\state.xml",
            r"\\?\C:\Windows\win.ini",
            r"relativa\state.xml",
        ] {
            let error = read_local_file(Path::new(path), 1024).expect_err(path);
            assert!(
                error.reason.to_string().contains("rutas de red"),
                "{path}: {error}"
            );
        }
    }

    #[test]
    fn un_archivo_que_otro_esta_escribiendo_no_se_lee() {
        let tree = TempTree::new("leer-escritor");
        let _writer = std::fs::OpenOptions::new()
            .write(true)
            .open(&tree.file)
            .expect("se abre para escribir");
        let error = read_local_file(&tree.file, 1024).expect_err("puede cambiar mientras se lee");
        assert!(error.reason.to_string().contains("escribir"), "{error}");
    }

    /// Hallazgo `X-fef995a890`: quien mantiene una vista mapeada con escritura puede cambiar el
    /// contenido aunque ya no tenga ningún handle abierto, y ReWALL leería la firma de un contenido
    /// y los textos de otro. Un archivo así no se abre para leerlo.
    #[test]
    fn un_archivo_con_una_vista_mapeada_con_escritura_no_se_lee() {
        use std::os::windows::io::AsRawHandle as _;
        use windows::Win32::System::Memory::{
            CreateFileMappingW, FILE_MAP_WRITE, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
        };

        let tree = TempTree::new("leer-vista");
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&tree.file)
            .expect("se abre para escribir");
        // SAFETY: el handle vive con `writer`; sin nombre ni seguridad.
        let section = unsafe {
            CreateFileMappingW(
                HANDLE(writer.as_raw_handle()),
                None,
                PAGE_READWRITE,
                0,
                0,
                None,
            )
        }
        .expect("se crea la sección");
        // SAFETY: la sección está abierta; 0 bytes es el archivo entero.
        let view = unsafe { MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0) };
        assert!(!view.Value.is_null(), "se mapea la vista");
        // Solo queda la vista: ni el handle del archivo ni el de la sección.
        // SAFETY: se abrió arriba y no se usa más.
        unsafe { CloseHandle(section) }.expect("se cierra la sección");
        drop(writer);

        let read = read_local_file(&tree.file, 1024).map(|_| ());
        let opened = local(&tree.file.to_string_lossy())
            .open_no_follow(FILE_GENERIC_READ, Want::File)
            .map(|_| ());
        // SAFETY: la vista la dio MapViewOfFile y solo se quita aquí.
        unsafe { UnmapViewOfFile(view) }.expect("se quita la vista");

        let error = read.expect_err("puede cambiar mientras se lee");
        assert!(error.reason.to_string().contains("escribir"), "{error}");
        assert_eq!(opened, Err(OpenError::InUse));
        // Sin la vista, sí.
        assert!(read_local_file(&tree.file, 1024).is_ok());
    }

    #[test]
    fn un_archivo_con_un_oplock_no_cuelga_la_lectura() {
        let tree = TempTree::new("leer-oplock");
        let oplock = crate::test_support::Oplock::read_write_handle(&tree.file)
            .expect("se concede el oplock");
        let path = tree.file.clone();
        let error =
            crate::test_support::query_with_oplock(oplock, move || read_local_file(&path, 1024))
                .expect_err("con el oplock de otro, no se lee");
        assert!(error.reason.to_string().contains("oplock"), "{error}");
    }

    #[test]
    fn el_nombre_de_un_archivo_de_la_misma_carpeta() {
        let path = local(r"C:\Carpeta\Programa.EXE");
        let es: Vec<u16> = "es-ES".encode_utf16().collect();
        let mui: Vec<u16> = "Programa.EXE.mui".encode_utf16().collect();
        let name = path.sibling(&[&es, &mui]);
        assert_eq!(
            String::from_utf16_lossy(&name),
            "C:\\Carpeta\\es-ES\\Programa.EXE.mui\0"
        );
    }

    // --- Carpetas que distinguen mayúsculas (hallazgos F-cf1309bf8d y F-a7cbc9f7f9) -------
    //
    // WFP da las rutas en minúsculas. En una carpeta que distingue mayúsculas (una cuenta sin
    // administrador puede activarlo en las suyas), `App.exe` y `app.exe` son dos archivos, y la
    // ruta de WFP no dice cuál generó el tráfico: se abriría el que se llama justo así, que puede
    // ser una copia de un programa firmado.

    /// Una carpeta temporal con `Sensible`, que distingue mayúsculas y tiene `App.exe` y
    /// `app.exe` (distintos), y `Sensible\Sub\Programa.EXE`, con `Sub` sin distinguirlas. Se
    /// borra al soltarla.
    struct CaseTree {
        root: PathBuf,
        dir: PathBuf,
    }

    impl CaseTree {
        fn new(tag: &str) -> Self {
            let root = std::env::temp_dir().join(format!("ReWALL-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let dir = root.join("Sensible");
            std::fs::create_dir_all(&dir).expect("se crea la carpeta temporal");
            // Se activa con la carpeta vacía (si no, fsutil no la activa aunque salga con 0), y
            // `Sub`, que la hereda al crearse, se deja sin ella.
            set_case_sensitive(&dir, true);
            let sub = dir.join("Sub");
            std::fs::create_dir(&sub).expect("se crea Sub");
            set_case_sensitive(&sub, false);
            std::fs::write(sub.join("Programa.EXE"), b"MZ").expect("se crea el archivo");
            std::fs::write(dir.join("App.exe"), b"MZ el del atacante").expect("se crea App.exe");
            std::fs::write(dir.join("app.exe"), b"MZ la copia firmada").expect("se crea app.exe");
            let mut names: Vec<String> = std::fs::read_dir(&dir)
                .expect("se lee la carpeta")
                .map(|entry| {
                    entry
                        .expect("entrada")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            assert_eq!(
                names,
                ["App.exe", "Sub", "app.exe"],
                "la carpeta distingue mayúsculas: App.exe y app.exe son dos archivos"
            );
            Self { root, dir }
        }

        /// La ruta de algo de la carpeta, en minúsculas, como la da WFP.
        fn lower(&self, relative: &str) -> PathBuf {
            PathBuf::from(self.dir.join(relative).to_string_lossy().to_lowercase())
        }
    }

    /// Activa o desactiva la distinción de mayúsculas de una carpeta propia con `fsutil`, que no
    /// pide administrador.
    fn set_case_sensitive(dir: &Path, on: bool) {
        let output = std::process::Command::new("fsutil")
            .args(["file", "setCaseSensitiveInfo"])
            .arg(dir)
            .arg(if on { "enable" } else { "disable" })
            .output()
            .expect("se ejecuta fsutil");
        assert!(
            output.status.success(),
            "fsutil cambia la distinción de mayúsculas de una carpeta propia: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    impl Drop for CaseTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn en_una_carpeta_que_distingue_mayusculas_la_ruta_de_wfp_no_se_abre() {
        let tree = CaseTree::new("mayusculas-sensible");
        // `App.exe` en minúsculas es `app.exe`, otro archivo: no se sabe cuál es.
        let path = tree.lower("App.exe");
        assert_eq!(real_case(&path), None, "{}", path.display());
        let error = file_exists(&path).expect_err("la ruta es ambigua: no se sabe");
        assert!(error.reason.to_string().contains("mayúsculas"), "{error}");
        let error =
            crate::identity::program_identity(&path).expect_err("la ruta es ambigua: no se sabe");
        assert!(error.reason.to_string().contains("mayúsculas"), "{error}");
        // También si la carpeta está en medio de la ruta.
        let inside = tree.lower(r"Sub\Programa.EXE");
        let error = file_exists(&inside).expect_err("la ruta es ambigua: no se sabe");
        assert!(error.reason.to_string().contains("mayúsculas"), "{error}");
    }

    #[test]
    fn una_carpeta_que_distingue_mayusculas_no_se_atraviesa() {
        assert_eq!(case_policy(0), Ok(()));
        assert_eq!(
            case_policy(FILE_CS_FLAG_CASE_SENSITIVE_DIR),
            Err(OpenError::CaseSensitive)
        );
        assert!(
            OpenError::CaseSensitive
                .reason()
                .to_string()
                .contains("mayúsculas")
        );
    }

    /// La huella de un archivo ([`FileStamp`]): no cambia sola, y sí al escribirlo, al poner otro en su ruta y
    /// al renombrar a ella uno que ya existía (auditoría de la fase 2, F-b8df06e5cd).
    #[test]
    fn la_huella_cambia_al_tocar_el_archivo_o_poner_otro() {
        let tree = TempTree::new("huella");
        let stamp = |path: &Path| file_stamp(path).expect("se mira").expect("existe");
        let wait = || std::thread::sleep(std::time::Duration::from_millis(50));
        let first = stamp(&tree.file);
        assert_eq!(stamp(&tree.file), first);
        wait();
        std::fs::write(&tree.file, b"otro contenido").expect("se escribe");
        let written = stamp(&tree.file);
        assert!(written.changed > first.changed, "{written:?}");

        // Uno preparado antes, con sus horas de entonces, renombrado a la ruta.
        let ready = tree.file.with_file_name("preparado.exe");
        std::fs::write(&ready, b"otro contenido").expect("se escribe");
        let before = stamp(&ready);
        wait();
        let now = UtcTime::from_system_time(std::time::SystemTime::now());
        wait();
        std::fs::rename(&ready, &tree.file).expect("se renombra");
        let renamed = stamp(&tree.file);
        assert_ne!(renamed.id, written.id);
        assert_eq!(renamed.id, before.id);
        assert!(!before.changed_after(now));
        assert!(renamed.changed_after(now), "{renamed:?} {now:?}");

        std::fs::remove_file(&tree.file).expect("se borra");
        assert_eq!(file_stamp(&tree.file).expect("se mira"), None);
    }
}
