//! Una carpeta del perfil del usuario en la que ReWALL guarda archivos suyos: `%LOCALAPPDATA%\ReWALL`.
//!
//! Cualquier programa de su cuenta puede cambiarla por un enlace en cualquier momento (`THREAT-MODEL.md`, P2), y
//! la ventana puede estar elevada: comprobar la ruta y después escribir por ella llevaría a escribir o borrar
//! donde ese programa no puede (F-9ffbfe630a). Por eso se llega a ella sin seguir enlaces (`files.rs`), se
//! mantiene abierta sin dejar que la borren o le cambien el nombre, y todo se hace relativo a su handle, nunca
//! otra vez por la ruta.

use std::fs::File;
use std::io::{self, Write as _};
use std::mem::{offset_of, size_of};
use std::os::windows::io::{AsRawHandle as _, OwnedHandle};
use std::path::Path;

use windows::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_RENAME_INFORMATION,
    FileRenameInformation, NtSetInformationFile,
};
use windows::Win32::Foundation::{HANDLE, RtlNtStatusToDosError};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_DIRECTORY, FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES, FILE_SHARE_MODE,
};
use windows::Win32::System::IO::IO_STATUS_BLOCK;

use crate::files::{
    self, OpenError, SHARE_ALL, Want, check_attributes, check_case_insensitive, child,
    delete_on_close, open_child,
};
use crate::private_folder::{SHARE, io_error, split};

/// Con `FILE_LIST_DIRECTORY`: sin pedir ningún acceso a los datos, Windows no tendría en cuenta que no se deja
/// borrar.
const ACCESS: FILE_ACCESS_RIGHTS =
    FILE_ACCESS_RIGHTS(FILE_LIST_DIRECTORY.0 | FILE_READ_ATTRIBUTES.0);

/// La carpeta, abierta. Mientras vive no se puede borrar ni cambiar de nombre.
pub struct ProfileFolder {
    folder: files::OwnedHandle,
}

impl ProfileFolder {
    /// Abre `path`, o la crea si no hay nada con ese nombre. La carpeta que la contiene ya existe. Falla si algún
    /// elemento de la ruta es un enlace, o si `path` no es una carpeta.
    pub fn open_or_create(path: &Path) -> io::Result<Self> {
        let (parent, name) =
            split(path).map_err(|problem| io::Error::other(format!("{problem:?}")))?;
        let parent = parent
            .open_no_follow(FILE_READ_ATTRIBUTES, Want::Any)
            .map_err(io_error)?;
        let parent = parent.file();
        check_case_insensitive(parent).map_err(io_error)?;
        let folder = match open_child(parent, &name, ACCESS, SHARE) {
            Err(OpenError::NotFound) => child(
                parent,
                &name,
                ACCESS,
                SHARE,
                FILE_CREATE,
                FILE_DIRECTORY_FILE,
                None,
            ),
            opened => opened,
        }
        .map_err(io_error)?;
        if check_attributes(&folder).map_err(io_error)? & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        check_case_insensitive(&folder).map_err(io_error)?;
        Ok(Self { folder })
    }

    /// Deja `content` en el archivo `name`, entero o nada: lo escribe en `temporary` y le cambia el nombre. Lo que
    /// hubiera en cualquiera de los dos, también un enlace, se sustituye; nunca se sigue.
    pub fn replace_file(&self, name: &str, temporary: &str, content: &[u8]) -> io::Result<()> {
        let name = plain_name(name)?;
        let temporary = plain_name(temporary)?;
        let access = FILE_ACCESS_RIGHTS(DELETE.0 | FILE_READ_ATTRIBUTES.0);
        // Se borra al cerrar el handle, antes de crear el nuevo.
        match open_child(&self.folder, &temporary, access, SHARE_ALL) {
            Ok(old) => {
                delete_on_close(&old).map_err(io_error)?;
            }
            Err(OpenError::NotFound) => {}
            Err(error) => return Err(io_error(error)),
        }
        // Sin compartirlo: nadie lo toca hasta que está en su sitio, y con él dentro la carpeta no se puede
        // convertir en un enlace (solo se puede con una vacía).
        let new = child(
            &self.folder,
            &temporary,
            FILE_ACCESS_RIGHTS(FILE_GENERIC_WRITE.0 | DELETE.0),
            FILE_SHARE_MODE(0),
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
            None,
        )
        .map_err(io_error)?;
        let mut new = File::from(OwnedHandle::from(new));
        let written = new
            .write_all(content)
            .and_then(|()| new.sync_all())
            .and_then(|()| rename_in_place(&new, &name));
        written.inspect_err(|_| {
            let _ = delete_on_close(&new);
        })
    }
}

/// Un nombre dentro de la carpeta, sin ruta ni flujo de datos.
fn plain_name(name: &str) -> io::Result<Vec<u16>> {
    if matches!(name, "" | "." | "..") || name.contains(['\\', '/', ':', '\0']) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(name.encode_utf16().collect())
}

/// Cambia el nombre de un archivo abierto con `DELETE`, sin sacarlo de su carpeta y sustituyendo lo que hubiera.
/// Con un nombre suelto y sin `RootDirectory` no se resuelve ninguna ruta. (`SetFileInformationByHandle` la
/// completaría con la carpeta actual.)
fn rename_in_place(file: &File, name: &[u16]) -> io::Result<()> {
    let bytes = name.len() * 2;
    let size = (offset_of!(FILE_RENAME_INFORMATION, FileName) + bytes)
        .max(size_of::<FILE_RENAME_INFORMATION>());
    let (Ok(length), Ok(total)) = (u32::try_from(bytes), u32::try_from(size)) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    // En palabras de 8 bytes, por la alineación de su `HANDLE`. Con ceros: `RootDirectory` queda nulo.
    let mut buffer = vec![0u64; size.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: `buffer` es nuestro, está alineado a 8 y tiene al menos `size` bytes: la estructura entera y, desde
    // `FileName`, los `bytes` del nombre, que se copian de `name`, con esa longitud.
    unsafe {
        (&raw mut (*info).Anonymous.ReplaceIfExists).write(1);
        (&raw mut (*info).FileNameLength).write(length);
        std::ptr::copy_nonoverlapping(
            name.as_ptr(),
            (&raw mut (*info).FileName).cast::<u16>(),
            name.len(),
        );
    }
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: el handle vive mientras `file`; `buffer` contiene la estructura completa y se pasa su tamaño;
    // `io_status` es nuestro. El handle es síncrono: al volver ya ha terminado.
    let status = unsafe {
        NtSetInformationFile(
            HANDLE(file.as_raw_handle()),
            &mut io_status,
            buffer.as_ptr().cast(),
            total,
            FileRenameInformation,
        )
    };
    if status.is_ok() {
        return Ok(());
    }
    // SAFETY: sin punteros; convierte un número en otro.
    let code = unsafe { RtlNtStatusToDosError(status) };
    Err(io::Error::from_raw_os_error(
        i32::try_from(code).unwrap_or(-1),
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("ReWALL-perfil-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).expect("se crea");
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn names(folder: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn crea_la_carpeta_y_sustituye_el_archivo_sin_dejar_restos() {
        let temp = Temp::new("sustituir");
        let path = temp.0.join("ReWALL");
        let folder = ProfileFolder::open_or_create(&path).expect("se crea");
        fs::write(path.join("a.nuevo"), "resto de otra vez").unwrap();
        for content in ["uno, el más largo", "dos"] {
            folder
                .replace_file("a.json", "a.nuevo", content.as_bytes())
                .expect("se guarda");
            assert_eq!(fs::read_to_string(path.join("a.json")).unwrap(), content);
        }
        assert_eq!(names(&path), ["a.json"]);
    }

    #[test]
    fn si_no_se_puede_poner_en_su_sitio_no_queda_el_temporal() {
        let temp = Temp::new("ocupado");
        let folder = ProfileFolder::open_or_create(&temp.0).expect("se abre");
        fs::create_dir(temp.0.join("a.json")).unwrap();
        assert!(folder.replace_file("a.json", "a.nuevo", b"x").is_err());
        assert_eq!(names(&temp.0), ["a.json"]);
    }

    #[test]
    fn abierta_no_se_deja_cambiar_de_nombre_ni_borrar() {
        let temp = Temp::new("sujeta");
        let path = temp.0.join("ReWALL");
        let folder = ProfileFolder::open_or_create(&path).expect("se crea");
        assert!(fs::rename(&path, temp.0.join("otra")).is_err());
        assert!(fs::remove_dir(&path).is_err());
        drop(folder);
        assert!(fs::remove_dir(&path).is_ok());
    }

    #[test]
    fn no_admite_rutas_como_nombres() {
        let temp = Temp::new("nombres");
        let folder = ProfileFolder::open_or_create(&temp.0).expect("se abre");
        for bad in ["", ".", "..", r"..\fuera", "a/b", "a:flujo"] {
            assert!(folder.replace_file(bad, "a.nuevo", b"x").is_err(), "{bad}");
            assert!(folder.replace_file("a.json", bad, b"x").is_err(), "{bad}");
        }
        assert!(names(&temp.0).is_empty());
    }
}
