//! Lo que la interfaz hace consigo misma al arrancar.

use std::fs::File;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};

use rewall_model::KnownFolder;
use rewall_model::identity::INSTALL_FOLDER;
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, SE_KERNEL_OBJECT, SetEntriesInAclW,
    SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACL, CreateWellKnownSid, DACL_SECURITY_INFORMATION, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_MAX_SID_SIZE, WinLocalSystemSid,
};
use windows::Win32::Storage::FileSystem::{
    FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
};
use windows::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, SetProcessWorkingSetSize,
};
use windows::core::{HSTRING, PWSTR};

use crate::pipe::UI_PROGRAM;
use crate::registry;
use crate::token::Token;

/// El archivo que se está ejecutando, sin los enlaces simbólicos ni *junctions* por los que se lanzara. De un
/// enlace duro da su nombre: para lanzar, [`window_program`].
fn own_image() -> std::io::Result<std::path::PathBuf> {
    // La ruta más larga que admite Windows.
    let mut path = vec![0u16; 32_768];
    let mut length = path.len() as u32;
    // SAFETY: el pseudo-handle de este proceso; `path` tiene el sitio que dice `length`, que vuelve con
    // lo que se ha escrito, sin el cero.
    unsafe {
        QueryFullProcessImageNameW(
            GetCurrentProcess(),
            PROCESS_NAME_WIN32,
            PWSTR(path.as_mut_ptr()),
            &raw mut length,
        )
    }?;
    path.truncate(length as usize);
    Ok(std::ffi::OsString::from_wide(&path).into())
}

/// Qué ejecutar para abrir otro proceso de la interfaz: la instalada, se haya lanzado esta como se haya
/// lanzado (I96). Sin instalación, el archivo que está en marcha, si no tiene más nombres.
pub fn window_program() -> std::io::Result<PathBuf> {
    // Del registro y no de la variable de entorno, que la puede cambiar el usuario.
    let installed = registry::program_files(KnownFolder::ProgramFiles)
        .ok()
        .flatten()
        .map(|folder| folder.join(INSTALL_FOLDER).join(UI_PROGRAM));
    launch_program(&own_image()?, installed.as_deref())
}

/// Un enlace duro es el mismo archivo con otro nombre, quizá en la carpeta de otro, que puede cambiar
/// después lo que haya con él: con más de un nombre no se sabe cuál se está lanzando.
fn launch_program(image: &Path, installed: Option<&Path>) -> std::io::Result<PathBuf> {
    if let Some(installed) = installed.filter(|installed| installed.is_file()) {
        return Ok(installed.to_owned());
    }
    if names(image)? > 1 {
        return Err(std::io::Error::other(
            "el ejecutable tiene más de un nombre",
        ));
    }
    Ok(image.to_owned())
}

/// Cuántos nombres (enlaces duros) tiene un archivo.
fn names(path: &Path) -> std::io::Result<u32> {
    let file = File::open(path)?;
    let mut info = FILE_STANDARD_INFO::default();
    // SAFETY: el handle vive mientras `file`; `info` es nuestro y se pasa su tamaño.
    unsafe {
        GetFileInformationByHandleEx(
            HANDLE(file.as_raw_handle()),
            FileStandardInfo,
            (&raw mut info).cast(),
            u32::try_from(size_of::<FILE_STANDARD_INFO>()).unwrap_or(0),
        )
    }?;
    Ok(info.NumberOfLinks)
}

/// Devuelve a Windows la memoria que este proceso no está usando: enseñar un aviso o el menú carga DLL
/// del sistema que luego no hacen falta, y la bandeja tiene que ocupar poco (R35). Lo que se vuelva a
/// necesitar, vuelve solo.
pub fn release_memory() {
    // SAFETY: el pseudo-handle de este proceso; los dos valores máximos piden vaciarlo.
    let _ = unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX) };
}

/// `SECURITY_MANDATORY_MEDIUM_RID`: la integridad de los programas normales del usuario.
const MEDIUM_INTEGRITY: u32 = 0x2000;

/// `true` si este proceso corre con integridad media o más. Un proceso aislado puede hacer que Windows
/// arranque la interfaz para un aviso con integridad baja (comprobado en Windows 11), y así no puede hablar
/// con el servicio. Si no se sabe, `false`.
pub fn has_medium_integrity() -> bool {
    Token::of_this_process()
        .and_then(|token| token.integrity())
        .is_ok_and(|level| level >= MEDIUM_INTEGRITY)
}

/// Deja que SYSTEM consulte este proceso. Sin esto, la interfaz que Windows arranca para un clic en un aviso
/// no puede hablar con el servicio: le pone una DACL que a SYSTEM solo le deja esperarla, y el servicio, que
/// corre sin privilegios de depuración (D7), no puede saber quién es (R30) y no la atiende. No le da nada que
/// SYSTEM no pueda conseguir ya.
pub fn allow_service_to_identify() -> std::io::Result<()> {
    // SAFETY: el pseudo-handle de este proceso, que no se cierra.
    let process = unsafe { GetCurrentProcess() };
    let mut old: *mut ACL = std::ptr::null_mut();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: el proceso es este; `old` apunta dentro de `descriptor`, que se libera al final.
    unsafe {
        GetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(&raw mut old),
            None,
            Some(&raw mut descriptor),
        )
    }
    .ok()?;
    let _descriptor = Local(descriptor.0);
    // Sin DACL todos pueden todo, también SYSTEM.
    if old.is_null() {
        return Ok(());
    }
    // De `u64`, para que el SID quede alineado.
    let mut system = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
    let mut size = SECURITY_MAX_SID_SIZE;
    let sid = PSID(system.as_mut_ptr().cast());
    // SAFETY: `system` tiene sitio para el SID más largo y `size` lo dice.
    unsafe { CreateWellKnownSid(WinLocalSystemSid, None, Some(sid), &raw mut size) }?;
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: (PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE).0,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP,
            ptstrName: PWSTR(sid.0.cast()),
            ..Default::default()
        },
    };
    let mut new: *mut ACL = std::ptr::null_mut();
    // SAFETY: la ACL de antes y el SID viven durante la llamada; `new` la reserva Windows.
    unsafe { SetEntriesInAclW(Some(&[access]), Some(old), &raw mut new) }.ok()?;
    let new = Local(new.cast());
    // SAFETY: el proceso es este y la ACL nueva vive durante la llamada.
    unsafe {
        SetSecurityInfo(
            process,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new.0.cast()),
            None,
        )
    }
    .ok()?;
    Ok(())
}

/// Memoria que reservó Windows y que se libera con `LocalFree`.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: la reservó Windows para quien la guarda aquí, su único dueño.
        unsafe { LocalFree(Some(HLOCAL(self.0))) };
    }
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
    use windows::Win32::Security::SetKernelObjectSecurity;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_ALL_ACCESS};

    use super::*;
    use crate::handle::raw;
    use crate::security::{self, SecurityDescriptor};

    /// Los dos tests que cambian la DACL de este proceso, de uno en uno.
    static OWN_DACL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Windows arranca la interfaz para un clic en un aviso con una DACL que a SYSTEM solo le deja
    /// esperarla (`0x100000`): el servicio no podía identificarla y le cerraba la conexión.
    #[test]
    fn un_proceso_arrancado_para_un_clic_se_deja_identificar_por_el_servicio() {
        let _one = OWN_DACL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_ALL_ACCESS;
        // SAFETY: sin punteros; el handle es de este proceso y lo cierra `OwnedHandle`.
        let handle = unsafe { OpenProcess(access, false, std::process::id()) }.expect("se abre");
        // SAFETY: lo acaba de abrir y nadie más lo cierra.
        let process = unsafe { OwnedHandle::from_raw_handle(handle.0) };
        let user = Token::of(&process)
            .and_then(|token| token.user())
            .expect("el usuario");
        let started_by_com = format!("D:(A;;0x1fffff;;;{user})(A;;0x100000;;;SY)");
        let descriptor = SecurityDescriptor::from_sddl(&started_by_com).expect("se entiende");
        // SAFETY: el proceso está abierto con `WRITE_DAC` y el descriptor vive durante la llamada.
        unsafe {
            SetKernelObjectSecurity(
                raw(&process),
                DACL_SECURITY_INFORMATION,
                PSECURITY_DESCRIPTOR(descriptor.as_ptr().cast_mut().cast()),
            )
        }
        .expect("se cambia");

        allow_service_to_identify().expect("se abre a SYSTEM");

        let now = security::dacl(&process).expect("se lee");
        // Consulta limitada y esperar: ni más.
        assert!(now.contains("(A;;0x101000;;;SY)"), "{now}");
        assert!(now.contains(&user), "{now}");
    }

    /// Sin DACL todos pueden todo: añadir ahí a SYSTEM dejaría fuera a los demás.
    #[test]
    fn un_proceso_sin_dacl_se_deja_como_esta() {
        let _one = OWN_DACL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: sin punteros; el handle es de este proceso y lo cierra `OwnedHandle`.
        let handle = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, std::process::id()) };
        // SAFETY: lo acaba de abrir y nadie más lo cierra.
        let process = unsafe { OwnedHandle::from_raw_handle(handle.expect("se abre").0) };
        let before = security::dacl(&process).expect("se lee");
        let set = |sddl: &str| {
            let descriptor = SecurityDescriptor::from_sddl(sddl).expect("se entiende");
            // SAFETY: el proceso está abierto con `WRITE_DAC` y el descriptor vive durante la llamada.
            unsafe {
                SetKernelObjectSecurity(
                    raw(&process),
                    DACL_SECURITY_INFORMATION,
                    PSECURITY_DESCRIPTOR(descriptor.as_ptr().cast_mut().cast()),
                )
            }
            .expect("se cambia");
        };
        set("D:NO_ACCESS_CONTROL");
        let without = security::dacl(&process).expect("se lee");
        let allowed = allow_service_to_identify();
        let after = security::dacl(&process).expect("se lee");
        set(&before);
        allowed.expect("no falla");
        assert_eq!(after, without);
    }

    #[test]
    fn los_tests_corren_con_integridad_media_o_mas() {
        assert!(has_medium_integrity());
    }

    /// La bandeja abre la ventana lanzándose a sí misma. Si la lanzaron por un enlace (D26), quien manda en
    /// su carpeta puede cambiarlo después: hay que lanzar el archivo que se está ejecutando, no el camino.
    #[test]
    fn la_imagen_propia_no_pasa_por_el_enlace_por_el_que_se_lanzo() {
        const CHILD: &str = "REWALL_TEST_OWN_IMAGE";
        if std::env::var_os(CHILD).is_some() {
            println!("IMAGE={}", own_image().expect("se sabe").display());
            return;
        }
        let dir = std::env::temp_dir().join(format!("ReWALL-test-image-{}", std::process::id()));
        let (real, link) = (dir.join("real"), dir.join("link"));
        std::fs::create_dir_all(&real).expect("se crea");
        let copy = real.join("copia.exe");
        std::fs::copy(std::env::current_exe().expect("este programa"), &copy).expect("se copia");
        let made = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&link, &real])
            .output()
            .expect("cmd");
        assert!(made.status.success(), "{made:?}");
        let output = std::process::Command::new(link.join("copia.exe"))
            .args([
                "--exact",
                "ui::process::tests::la_imagen_propia_no_pasa_por_el_enlace_por_el_que_se_lanzo",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .expect("arranca");
        let expected = std::fs::canonicalize(&copy).expect("existe");
        // Quita el enlace sin tocar lo de dentro, y después lo demás.
        let _ = std::fs::remove_dir(&link);
        let _ = std::fs::remove_dir_all(&dir);
        let text = String::from_utf8_lossy(&output.stdout);
        let image = text
            .lines()
            .find_map(|line| line.split_once("IMAGE=").map(|(_, path)| path.to_owned()))
            .unwrap_or_else(|| panic!("{text}"));
        let expected = expected.display().to_string();
        let expected = expected.trim_start_matches(r"\\?\");
        assert_eq!(image.to_lowercase(), expected.to_lowercase());
    }

    /// F-82b5d67a56: un enlace duro en la carpeta de otro es el mismo archivo con otro nombre, que su dueño
    /// puede cambiar después: ese nombre no se lanza.
    #[test]
    fn no_se_lanza_el_nombre_de_un_enlace_duro() {
        let dir = std::env::temp_dir().join(format!("ReWALL-test-hard-{}", std::process::id()));
        let (real, other) = (dir.join("real"), dir.join("otra"));
        std::fs::create_dir_all(&real).expect("se crea");
        std::fs::create_dir_all(&other).expect("se crea");
        let installed = real.join("rewall-ui.exe");
        let link = other.join("rewall-ui.exe");
        std::fs::write(&installed, b"interfaz").expect("se escribe");
        std::fs::hard_link(&installed, &link).expect("se enlaza");
        let missing = dir.join("no-esta.exe");

        // Con ReWALL instalado, se lanza el instalado, se haya lanzado este como se haya lanzado.
        let through_link = launch_program(&link, Some(&installed));
        let direct = launch_program(&installed, Some(&installed));
        // Sin instalación, un archivo con más de un nombre no se lanza.
        let without = launch_program(&link, None);
        let gone = launch_program(&link, Some(&missing));
        std::fs::remove_file(&link).expect("se quita");
        let single = launch_program(&installed, None);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(through_link.ok().as_ref(), Some(&installed));
        assert_eq!(direct.ok().as_ref(), Some(&installed));
        assert!(without.is_err(), "{without:?}");
        assert!(gone.is_err(), "{gone:?}");
        assert_eq!(single.ok().as_ref(), Some(&installed));
    }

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
