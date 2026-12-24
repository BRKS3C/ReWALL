//! Lo que la instalación hace con la interfaz (`rewall-ui.exe`): que arranque con la sesión de cada usuario,
//! cerrarla y borrar lo que Windows apunta de ella. Todo exige administrador. Lo usa `rewall service`; el
//! servicio, no.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::{FromRawHandle as _, OwnedHandle};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rewall_model::{Guid, KnownFolder, ProbeReason};
use windows::UI::Notifications::ToastNotificationManager;
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HWND, LPARAM, WAIT_OBJECT_0, WIN32_ERROR, WPARAM,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_DEBUG_NAME,
    SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_QUERY_VALUE, KEY_READ, REG_SAM_FLAGS, REG_SZ,
    RegDeleteKeyValueW, RegDeleteKeyW, RegSetKeyValueW,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetClassNameW, GetWindowThreadProcessId, PostMessageW, WM_APP, WM_CLOSE,
};
use windows::core::{BOOL, HSTRING, PCWSTR, PWSTR};

use crate::files;
use crate::handle::raw;
use crate::registry::{self, RegKey};
use crate::{MAX_NT_PATH, wide, win32_error};

/// La clase de la ventana oculta de la interfaz, con la que se le pide que se cierre.
pub const TRAY_CLASS: &str = "ReWALL.Tray";
/// Con el que la desinstalación le pide que recoja lo suyo y se cierre.
pub const UNINSTALL_MESSAGE: u32 = WM_APP + 3;

const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
/// Donde Windows apunta que un arranque se ha desactivado.
const APPROVED: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const NOTIFY_ICONS: &str = r"Control Panel\NotifyIconSettings";
const AUMIDS: &str = r"SOFTWARE\Classes\AppUserModelId";
const CLASSES: &str = r"SOFTWARE\Classes\CLSID";
/// Donde Windows apunta, en cada usuario, las preferencias de los avisos de cada aplicación. No las
/// borra nunca solo.
const TOAST_SETTINGS: [&str; 2] = [
    r"Software\Microsoft\Windows\CurrentVersion\Notifications\Settings",
    r"Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup",
];
/// `FOLDERID_ProgramFilesX64`, como lo escribe Windows en [`NOTIFY_ICONS`].
const PROGRAM_FILES_ID: &str = "{6D809377-6AF0-444B-8957-A3773F02200E}";
/// El derecho `DELETE` sobre una clave.
const KEY_DELETE: REG_SAM_FLAGS = REG_SAM_FLAGS(0x0001_0000);
/// Perfiles cargados y iconos de cada uno: de sobra, y no se recorre sin fin.
const MAX_ENTRIES: usize = 4096;

fn failed(code: WIN32_ERROR) -> ProbeReason {
    ProbeReason::Windows(win32_error(code))
}

fn windows_failed(error: windows::core::Error) -> ProbeReason {
    ProbeReason::windows_message(error.message())
}

fn done(code: WIN32_ERROR) -> Result<(), ProbeReason> {
    match code {
        ERROR_SUCCESS => Ok(()),
        other => Err(failed(other)),
    }
}

/// Que al iniciar sesión cualquier usuario arranque `command`, apuntado como `name`.
pub fn set_autostart(name: &str, command: &str) -> Result<(), ProbeReason> {
    let (key, name, data) = (
        wide(RUN).ok_or(ProbeReason::NulInPath)?,
        wide(name).ok_or(ProbeReason::NulInPath)?,
        wide(command).ok_or(ProbeReason::NulInPath)?,
    );
    let bytes = u32::try_from(data.len() * 2).map_err(|_| ProbeReason::BadPathElement)?;
    // SAFETY: textos terminados en cero y el dato con su tamaño en bytes, contando el cero.
    done(unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(name.as_ptr()),
            REG_SZ.0,
            Some(data.as_ptr().cast()),
            bytes,
        )
    })
}

/// Lo que arranca con ese nombre, o `None` si no hay nada.
pub fn autostart(name: &str) -> Result<Option<String>, ProbeReason> {
    let Some(key) = RegKey::open(HKEY_LOCAL_MACHINE, RUN, KEY_QUERY_VALUE).map_err(failed)? else {
        return Ok(None);
    };
    key.string(name).map_err(failed)
}

/// Deja de arrancar `name`, y olvida que se desactivara. Sin nada apuntado, no hace nada.
pub fn remove_autostart(name: &str) -> Result<(), ProbeReason> {
    let name = wide(name).ok_or(ProbeReason::NulInPath)?;
    for key in [RUN, APPROVED] {
        let key = wide(key).ok_or(ProbeReason::NulInPath)?;
        // SAFETY: textos terminados en cero.
        let code = unsafe {
            RegDeleteKeyValueW(
                HKEY_LOCAL_MACHINE,
                PCWSTR(key.as_ptr()),
                PCWSTR(name.as_ptr()),
            )
        };
        if code != ERROR_FILE_NOT_FOUND {
            done(code)?;
        }
    }
    Ok(())
}

/// Cómo se registran los avisos de una aplicación sin empaquetar.
#[derive(Debug, Clone)]
pub struct ToastApp<'a> {
    /// El AUMID: con él se enseñan y se borran.
    pub aumid: &'a str,
    /// El nombre que Windows pone encima de cada aviso.
    pub name: &'a str,
    /// El CLSID del activador, que recibe los clics.
    pub activator: Guid,
    /// El programa que arranca Windows si hay un clic y no está en marcha.
    pub program: &'a Path,
    /// El logo, un PNG en la carpeta de instalación.
    pub icon: &'a Path,
}

fn activator_key(activator: Guid) -> String {
    format!(r"{CLASSES}\{activator}")
}

/// La orden con la que Windows arranca `program` para un clic.
fn activator_command(program: &Path) -> String {
    format!("\"{}\" -ToastActivated", program.display())
}

/// Escribe un valor de texto de `HKLM`, creando la clave si falta.
fn set_text(key: &str, value: &str, data: &str) -> Result<(), ProbeReason> {
    let (key, value, data) = (
        wide(key).ok_or(ProbeReason::NulInPath)?,
        wide(value).ok_or(ProbeReason::NulInPath)?,
        wide(data).ok_or(ProbeReason::NulInPath)?,
    );
    let bytes = u32::try_from(data.len() * 2).map_err(|_| ProbeReason::BadPathElement)?;
    // SAFETY: textos terminados en cero y el dato con su tamaño en bytes, contando el cero.
    done(unsafe {
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(key.as_ptr()),
            PCWSTR(value.as_ptr()),
            REG_SZ.0,
            Some(data.as_ptr().cast()),
            bytes,
        )
    })
}

/// Borra una clave de `HKLM` sin subclaves. Si no está, no es un fallo.
fn delete_key(key: &str) -> Result<(), ProbeReason> {
    let key = wide(key).ok_or(ProbeReason::NulInPath)?;
    // SAFETY: un texto terminado en cero.
    let code = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, PCWSTR(key.as_ptr())) };
    if code == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    done(code)
}

/// Registra el AUMID y el activador para todos los usuarios.
pub fn register_toasts(app: &ToastApp<'_>) -> Result<(), ProbeReason> {
    let aumid = format!(r"{AUMIDS}\{}", app.aumid);
    let activator = activator_key(app.activator);
    set_text(
        &format!(r"{activator}\LocalServer32"),
        "",
        &activator_command(app.program),
    )?;
    set_text(&aumid, "DisplayName", app.name)?;
    set_text(&aumid, "IconUri", &app.icon.to_string_lossy())?;
    set_text(&aumid, "CustomActivator", &app.activator.to_string())
}

/// La orden del activador registrado, o `None`.
pub fn toast_activator_command(activator: Guid) -> Result<Option<String>, ProbeReason> {
    let path = format!(r"{}\LocalServer32", activator_key(activator));
    let Some(key) = RegKey::open(HKEY_LOCAL_MACHINE, &path, KEY_QUERY_VALUE).map_err(failed)?
    else {
        return Ok(None);
    };
    key.string("").map_err(failed)
}

/// Quita el registro, salvo que el activador arranque otro programa. `true` si había algo.
pub fn unregister_toasts(
    aumid: &str,
    activator: Guid,
    program: &Path,
) -> Result<bool, ProbeReason> {
    let command = toast_activator_command(activator)?;
    if command
        .as_deref()
        .is_some_and(|command| !command.eq_ignore_ascii_case(&activator_command(program)))
    {
        return Ok(false);
    }
    let key = activator_key(activator);
    delete_key(&format!(r"{key}\LocalServer32"))?;
    delete_key(&key)?;
    delete_key(&format!(r"{AUMIDS}\{aumid}"))?;
    Ok(command.is_some())
}

/// Quita del centro de notificaciones los avisos de `aumid` **de este usuario**. Los de otro usuario
/// no se pueden tocar desde aquí: los quita su interfaz al cerrarse ([`UNINSTALL_MESSAGE`]).
pub fn clear_toasts(aumid: &str) -> Result<(), ProbeReason> {
    ToastNotificationManager::History()
        .and_then(|history| history.ClearWithId(&HSTRING::from(aumid)))
        .map_err(windows_failed)
}

/// Abre una clave de la colmena de un usuario sin seguir ningún enlace por el camino: en ella manda él.
fn open_without_links(root: &RegKey, path: &str, access: REG_SAM_FLAGS) -> Option<RegKey> {
    let mut parts = path.split('\\');
    let mut key = RegKey::open_without_following(root.raw(), parts.next()?, KEY_READ)
        .ok()
        .flatten()?;
    let mut parts = parts.peekable();
    while let Some(part) = parts.next() {
        let access = if parts.peek().is_none() {
            access
        } else {
            KEY_READ
        };
        key = RegKey::open_without_following(key.raw(), part, access)
            .ok()
            .flatten()?;
    }
    Some(key)
}

/// Borra lo que Windows apunta de los avisos de `aumid`, en los usuarios con la sesión cargada. Como
/// con los iconos, lo que no se deje borrar se queda.
pub fn forget_toast_settings(aumid: &str) -> Result<(), ProbeReason> {
    let users = RegKey::open(HKEY_USERS, "", KEY_READ)
        .map_err(failed)?
        .ok_or_else(|| failed(ERROR_FILE_NOT_FOUND))?;
    for user in users.subkeys(MAX_ENTRIES).map_err(failed)? {
        for parent in TOAST_SETTINGS {
            let path = format!(r"{user}\{parent}\{aumid}");
            let access = KEY_QUERY_VALUE | KEY_DELETE;
            if let Some(key) = open_without_links(&users, &path, access) {
                let _ = key.delete();
            }
        }
    }
    Ok(())
}

/// `AppData\Local` del usuario de este proceso, por el perfil que dice `HKLM` y no por el entorno ni por
/// `HKCU`: cualquier programa del usuario podría cambiarlos para que la ventana escribiera en otro sitio, y
/// elevada, en uno en el que él no puede. Es la misma carpeta que borra [`forget_user_settings`].
pub fn own_local_app_data() -> Option<PathBuf> {
    let sid = crate::token::Token::of_this_process()
        .and_then(|token| token.user())
        .ok()?;
    let profile = registry::profile_of(&sid).ok()??;
    Some(profile.join(r"AppData\Local"))
}

/// Borra los ajustes de la interfaz (`names`, en `AppData\Local\<folder>`) de **todos** los usuarios del PC,
/// con la sesión abierta o no, sin seguir enlaces. En cada perfil manda su usuario: lo que no se deje borrar se
/// queda, sin que eso haga fallar la desinstalación. `true` si se borró algo.
pub fn forget_user_settings(folder: &str, names: &[&str]) -> Result<bool, ProbeReason> {
    let profiles = registry::user_profiles(MAX_ENTRIES).map_err(failed)?;
    Ok(forget_in_profiles(&profiles, folder, names))
}

fn forget_in_profiles(profiles: &[PathBuf], folder: &str, names: &[&str]) -> bool {
    let mut removed = false;
    for profile in profiles {
        let path = profile.join(r"AppData\Local").join(folder);
        removed |= files::remove_from_folder(&path, names).unwrap_or(false);
    }
    removed
}

/// ¿Es `stored`, como lo apunta Windows, el programa `program`?
fn is_program(stored: &str, program: &Path, program_files: Option<&Path>) -> bool {
    let program_text = program.to_string_lossy();
    if stored.eq_ignore_ascii_case(&program_text) {
        return true;
    }
    let Some(rest) = program_files.and_then(|folder| program.strip_prefix(folder).ok()) else {
        return false;
    };
    stored.eq_ignore_ascii_case(&format!(r"{PROGRAM_FILES_ID}\{}", rest.to_string_lossy()))
}

/// Borra lo que Windows apunta de los iconos de bandeja de `program`, en los usuarios con la sesión cargada.
/// Windows no lo quita nunca solo.
///
/// Es la colmena de cada usuario, y en ella manda él: lo que no se deje mirar o borrar se queda, sin que
/// eso haga fallar la desinstalación ni impida limpiar lo de los demás.
pub fn forget_tray_icon(program: &Path) -> Result<(), ProbeReason> {
    let program_files = registry::program_files(KnownFolder::ProgramFiles)
        .ok()
        .flatten();
    let users = RegKey::open(HKEY_USERS, "", KEY_READ)
        .map_err(failed)?
        .ok_or_else(|| failed(ERROR_FILE_NOT_FOUND))?;
    for user in users.subkeys(MAX_ENTRIES).map_err(failed)? {
        let path = format!(r"{user}\{NOTIFY_ICONS}");
        let Ok(Some(icons)) = RegKey::open(HKEY_USERS, &path, KEY_READ) else {
            continue;
        };
        for entry in icons.subkeys(MAX_ENTRIES).unwrap_or_default() {
            // Un usuario puede poner un enlace hacia cualquier clave: no se sigue, y se borra la misma
            // clave que se ha mirado, sin nada de dentro.
            let access = KEY_QUERY_VALUE | KEY_DELETE;
            let Ok(Some(icon)) = RegKey::open_without_following(icons.raw(), &entry, access) else {
                continue;
            };
            let stored = icon.string("ExecutablePath").ok().flatten();
            if stored.is_some_and(|stored| is_program(&stored, program, program_files.as_deref())) {
                let _ = icon.delete();
            }
        }
    }
    Ok(())
}

/// El ejecutable de un proceso, si se puede saber.
fn image_of(process: &OwnedHandle) -> Option<PathBuf> {
    let mut buffer = vec![0u16; MAX_NT_PATH + 1];
    let mut len = u32::try_from(buffer.len()).ok()?;
    // SAFETY: el proceso está abierto con permiso de consulta; `len` dice cuánto cabe en `buffer`.
    unsafe {
        QueryFullProcessImageNameW(
            raw(process),
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }
    .ok()?;
    let path = buffer.get(..usize::try_from(len).ok()?)?;
    Some(OsString::from_wide(path).into())
}

fn is_same(one: &Path, other: &Path) -> bool {
    one.as_os_str().eq_ignore_ascii_case(other)
}

fn open_process(pid: u32) -> Option<OwnedHandle> {
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;
    // SAFETY: sin punteros; el handle lo cierra `OwnedHandle`.
    let handle = unsafe { OpenProcess(access, false, pid) }.ok()?;
    // SAFETY: lo acaba de abrir `OpenProcess` y nadie más lo cierra.
    Some(unsafe { OwnedHandle::from_raw_handle(handle.0) })
}

/// Los procesos que ejecutan `program`, de cualquier usuario.
fn running(program: &Path) -> Result<Vec<(u32, OwnedHandle)>, ProbeReason> {
    let name = program.file_name().ok_or(ProbeReason::BadPathElement)?;
    // SAFETY: sin punteros; el handle lo cierra `OwnedHandle`.
    let snapshot =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.map_err(windows_failed)?;
    // SAFETY: lo acaba de abrir y nadie más lo cierra.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot.0) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = Vec::new();
    // SAFETY: la foto está abierta y `entry` dice su tamaño.
    let mut more = unsafe { Process32FirstW(raw(&snapshot), &mut entry) }.is_ok();
    while more {
        let length = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        if OsString::from_wide(&entry.szExeFile[..length]).eq_ignore_ascii_case(name)
            && let Some(process) = open_process(entry.th32ProcessID)
            && image_of(&process).is_some_and(|image| is_same(&image, program))
        {
            found.push((entry.th32ProcessID, process));
        }
        // SAFETY: como arriba.
        more = unsafe { Process32NextW(raw(&snapshot), &mut entry) }.is_ok();
    }
    Ok(found)
}

struct Ask<'a> {
    pids: &'a [u32],
}

/// Pide que se cierre cada ventana de la interfaz de esos procesos.
extern "system" fn ask_to_close(window: HWND, context: LPARAM) -> BOOL {
    // SAFETY: `context` es el `Ask` que pasa `close_running`, vivo mientras dura `EnumWindows`.
    let ask = unsafe { &*(context.0 as *const Ask<'_>) };
    let mut pid = 0;
    let mut class = [0u16; 64];
    // SAFETY: las salidas son nuestras, con su tamaño.
    let length = unsafe {
        GetWindowThreadProcessId(window, Some(&mut pid));
        GetClassNameW(window, &mut class)
    };
    let length = usize::try_from(length).unwrap_or(0).min(class.len());
    if ask.pids.contains(&pid) && String::from_utf16_lossy(&class[..length]) == TRAY_CLASS {
        // SAFETY: un mensaje sin punteros; si la ventana ya no está, falla sin más.
        let post = |message| unsafe { PostMessageW(Some(window), message, WPARAM(0), LPARAM(0)) };
        // Primero, que recoja sus avisos; si no lo entiende, que se cierre igual.
        let _ = post(UNINSTALL_MESSAGE);
        let _ = post(WM_CLOSE);
    }
    BOOL(1)
}

/// Un administrador solo puede abrir los procesos de otros usuarios con este privilegio, que tiene apagado.
fn enable_debug_privilege() -> windows::core::Result<()> {
    let mut token = Default::default();
    // SAFETY: el pseudo-handle de este proceso y una salida válida.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &mut token) }?;
    // SAFETY: lo acaba de abrir `OpenProcessToken`.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    let mut privileges = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Attributes: SE_PRIVILEGE_ENABLED,
            ..Default::default()
        }],
    };
    // SAFETY: un nombre fijo y una salida válida; `privileges` vive durante la llamada.
    unsafe {
        LookupPrivilegeValueW(None, SE_DEBUG_NAME, &mut privileges.Privileges[0].Luid)?;
        AdjustTokenPrivileges(
            raw(&token),
            false,
            Some(&raw const privileges),
            0,
            None,
            None,
        )
    }
}

/// Cierra los procesos que ejecutan `program`: les pide que se cierren, para que quiten su icono, y a los que
/// sigan pasado `limit` los termina. Devuelve cuántos había.
pub fn close_running(program: &Path, limit: Duration) -> Result<usize, ProbeReason> {
    // Sin él solo se ven los de este usuario: lo que quede lo dirá el borrado de la carpeta.
    let _ = enable_debug_privilege();
    let processes = running(program)?;
    if processes.is_empty() {
        return Ok(0);
    }
    let pids: Vec<u32> = processes.iter().map(|(pid, _)| *pid).collect();
    let ask = Ask { pids: &pids };
    // SAFETY: `ask` vive hasta que `EnumWindows` vuelve, y la función tiene la firma que pide.
    let _ = unsafe { EnumWindows(Some(ask_to_close), LPARAM(&raw const ask as isize)) };
    let deadline = Instant::now() + limit;
    for (_, process) in &processes {
        let left = deadline.saturating_duration_since(Instant::now());
        let millis = u32::try_from(left.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: el proceso está abierto con `PROCESS_SYNCHRONIZE` y `PROCESS_TERMINATE`.
        unsafe {
            if WaitForSingleObject(raw(process), millis) != WAIT_OBJECT_0 {
                // Con 1: se distingue del que se ha cerrado solo. Si falla (acaba de terminar, por
                // ejemplo), no hay nada más que hacer: lo que quede en marcha lo dirá el borrado de la
                // carpeta.
                let _ = TerminateProcess(raw(process), 1);
                WaitForSingleObject(raw(process), 5000);
            }
        }
    }
    Ok(processes.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconoce_el_programa_como_lo_apunta_windows() {
        let files = Path::new(r"C:\Program Files");
        let program = files.join(r"ReWALL\rewall-ui.exe");
        let is = |stored: &str| is_program(stored, &program, Some(files));
        assert!(is(r"c:\program files\rewall\REWALL-UI.EXE"));
        assert!(is(
            r"{6D809377-6AF0-444B-8957-A3773F02200E}\ReWALL\rewall-ui.exe"
        ));
        assert!(!is(
            r"{6D809377-6AF0-444B-8957-A3773F02200E}\ReWALL2\rewall-ui.exe"
        ));
        assert!(!is(r"C:\otro\rewall-ui.exe"));
        assert!(!is(""));
        assert!(!is_program(
            r"{6D809377-6AF0-444B-8957-A3773F02200E}\x\rewall-ui.exe",
            Path::new(r"D:\x\rewall-ui.exe"),
            Some(files)
        ));
    }

    #[test]
    fn los_ajustes_de_cada_perfil_se_borran_y_uno_que_falla_no_para_los_demas() {
        let base = std::env::temp_dir().join(format!("ReWALL-perfiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let profile = |name: &str| {
            let folder = base.join(name).join(r"AppData\Local\ReWALL-test");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("settings.json"), b"{}").unwrap();
            (base.join(name), folder)
        };
        let (first, one) = profile("uno");
        let (second, two) = profile("dos");
        // Un perfil de red no se toca, ni uno sin nada.
        let others = [PathBuf::from(r"\\192.0.2.1\perfil"), base.join("vacio")];
        let profiles = [first, others[0].clone(), others[1].clone(), second];
        assert!(forget_in_profiles(
            &profiles,
            "ReWALL-test",
            &["settings.json"]
        ));
        assert!(!one.exists() && !two.exists(), "se quita cada uno");
        assert!(!forget_in_profiles(
            &profiles,
            "ReWALL-test",
            &["settings.json"]
        ));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// La carpeta de los ajustes sale de `HKLM`, como la que se borra al desinstalar: ni el entorno ni `HKCU`,
    /// que cambia cualquier programa del usuario, deciden dónde escribe la ventana.
    #[test]
    fn la_carpeta_propia_sale_del_perfil_de_hklm() {
        let own = own_local_app_data().expect("este usuario tiene perfil");
        let profiles = registry::user_profiles(MAX_ENTRIES).unwrap();
        assert!(
            profiles.iter().any(|p| p.join(r"AppData\Local") == own),
            "{own:?}"
        );
        let variable = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA");
        assert!(own.as_os_str().eq_ignore_ascii_case(&variable), "{own:?}");
    }

    #[test]
    fn los_perfiles_de_este_pc_incluyen_el_de_este_usuario() {
        let profiles = registry::user_profiles(MAX_ENTRIES).expect("está en el registro");
        let own = std::env::var_os("USERPROFILE").expect("USERPROFILE");
        assert!(
            profiles
                .iter()
                .any(|p| p.as_os_str().eq_ignore_ascii_case(&own)),
            "{profiles:?}"
        );
    }

    #[test]
    fn sin_nada_apuntado_no_hay_arranque_ni_procesos() {
        let name = "ReWALL-test-no-existe";
        assert_eq!(autostart(name), Ok(None));
        let program = Path::new(r"C:\no\existe\rewall-ui-test.exe");
        assert_eq!(close_running(program, Duration::ZERO), Ok(0));
    }

    /// Claves de registro de prueba en la colmena de este usuario, volátiles.
    mod keys {
        use windows::Wdk::System::Registry::NtDeleteKey;
        use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
        use windows::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, REG_LINK, REG_OPEN_CREATE_OPTIONS,
            REG_OPTION_CREATE_LINK, REG_OPTION_OPEN_LINK, REG_OPTION_VOLATILE, REG_SZ, RegCloseKey,
            RegCreateKeyExW, RegOpenKeyExW, RegSetValueExW,
        };
        use windows::core::{PCWSTR, w};

        use crate::wide;

        fn create(path: &str, options: REG_OPEN_CREATE_OPTIONS) -> HKEY {
            let path = wide(path).unwrap();
            let mut key = HKEY::default();
            // SAFETY: textos terminados en cero y una salida válida.
            let code = unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(path.as_ptr()),
                    None,
                    None,
                    options,
                    KEY_ALL_ACCESS,
                    None,
                    &mut key,
                    None,
                )
            };
            assert_eq!(code, ERROR_SUCCESS, "se crea la clave");
            key
        }

        fn set(
            key: HKEY,
            name: PCWSTR,
            kind: windows::Win32::System::Registry::REG_VALUE_TYPE,
            data: &[u16],
        ) {
            let bytes: Vec<u8> = data.iter().flat_map(|unit| unit.to_le_bytes()).collect();
            // SAFETY: la clave está abierta y el nombre termina en cero.
            let code = unsafe { RegSetValueExW(key, name, None, kind, Some(&bytes)) };
            assert_eq!(code, ERROR_SUCCESS, "se escribe");
            // SAFETY: la abrió `create` y no se usa más.
            let _ = unsafe { RegCloseKey(key) };
        }

        pub fn with_program(path: &str, program: &str) {
            let data = wide(program).unwrap();
            set(
                create(path, REG_OPTION_VOLATILE),
                w!("ExecutablePath"),
                REG_SZ,
                &data,
            );
        }

        /// Un enlace del registro en `path` hacia `target`, una ruta del núcleo (`\Registry\…`).
        pub fn link(path: &str, target: &str) {
            let options = REG_OPEN_CREATE_OPTIONS(REG_OPTION_VOLATILE.0 | REG_OPTION_CREATE_LINK.0);
            // Sin el cero del final.
            let data: Vec<u16> = target.encode_utf16().collect();
            set(
                create(path, options),
                w!("SymbolicLinkValue"),
                REG_LINK,
                &data,
            );
        }

        fn open(path: &str) -> Option<HKEY> {
            let path = wide(path).unwrap();
            let mut key = HKEY::default();
            // SAFETY: textos terminados en cero y una salida válida.
            let code = unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    PCWSTR(path.as_ptr()),
                    Some(REG_OPTION_OPEN_LINK.0),
                    KEY_ALL_ACCESS,
                    &mut key,
                )
            };
            (code == ERROR_SUCCESS).then_some(key)
        }

        pub fn exists(path: &str) -> bool {
            open(path)
                // SAFETY: recién abierta.
                .map(|key| unsafe { RegCloseKey(key) })
                .is_some()
        }

        /// Borra la clave o el propio enlace, sin seguirlo (con `RegDeleteKeyW` y un nombre
        /// vacío se borraría su destino y el enlace quedaría).
        pub fn remove(path: &str) {
            if let Some(key) = open(path) {
                // SAFETY: la clave está abierta con todos los permisos.
                unsafe {
                    let _ = NtDeleteKey(HANDLE(key.0));
                    let _ = RegCloseKey(key);
                }
            }
        }
    }

    /// La colmena de un usuario la escribe él: un enlace suyo hacia otra clave no puede hacer que el
    /// administrador que desinstala la borre.
    #[test]
    fn al_olvidar_un_icono_no_se_sigue_un_enlace_del_registro() {
        let id = std::process::id();
        let program = PathBuf::from(format!(r"C:\ReWALL-test-{id}\rewall-ui.exe"));
        let target = format!(r"Software\ReWALL-test-enlace-{id}");
        let link = format!(r"{NOTIFY_ICONS}\ReWALL-test-enlace-{id}");
        let plain = format!(r"{NOTIFY_ICONS}\ReWALL-test-normal-{id}");
        let user = crate::token::Token::of_this_process()
            .and_then(|token| token.user())
            .unwrap();
        keys::with_program(&target, &program.to_string_lossy());
        keys::with_program(&plain, &program.to_string_lossy());
        keys::link(&link, &format!(r"\Registry\User\{user}\{target}"));

        let forgotten = forget_tray_icon(&program);
        let left = (keys::exists(&plain), keys::exists(&target));
        for key in [&link, &plain, &target] {
            keys::remove(key);
        }
        assert_eq!(forgotten, Ok(()));
        assert!(!left.0, "no borra la entrada del programa");
        assert!(left.1, "ha seguido el enlace y ha borrado lo de otro sitio");
    }

    /// Hallazgo `F-629ec65f87`: donde ReWALL espera los ajustes de sus avisos, el usuario pone un
    /// enlace hacia una clave que no es suya. Se borra, si acaso, el enlace: nunca su destino.
    #[test]
    fn al_olvidar_los_avisos_se_borra_el_enlace_y_no_su_destino() {
        let id = std::process::id();
        let aumid = format!("ReWALL-test-avisos-enlace-{id}");
        let target = format!(r"Software\ReWALL-test-avisos-destino-{id}");
        let link = format!(r"{}\{aumid}", TOAST_SETTINGS[0]);
        let user = crate::token::Token::of_this_process()
            .and_then(|token| token.user())
            .unwrap();
        keys::with_program(&target, "de otro");
        keys::link(&link, &format!(r"\Registry\User\{user}\{target}"));

        let forgotten = forget_toast_settings(&aumid);
        let left = (keys::exists(&link), keys::exists(&target));
        for key in [&link, &target] {
            keys::remove(key);
        }
        assert_eq!(forgotten, Ok(()));
        assert!(left.1, "ha seguido el enlace y ha borrado lo de otro sitio");
        assert!(!left.0, "el enlace sigue");
    }

    /// Un usuario puede poner su entrada de forma que no se deje borrar (aquí, con una clave dentro): eso no
    /// puede hacer que la desinstalación falle, ni dejar las demás.
    #[test]
    fn una_entrada_que_no_se_deja_borrar_no_hace_fallar_la_desinstalacion() {
        let id = std::process::id();
        let program = PathBuf::from(format!(r"C:\ReWALL-test-terco-{id}\rewall-ui.exe"));
        let stubborn = format!(r"{NOTIFY_ICONS}\ReWALL-test-terco-{id}");
        let inside = format!(r"{stubborn}\dentro");
        let plain = format!(r"{NOTIFY_ICONS}\ReWALL-test-suelto-{id}");
        keys::with_program(&stubborn, &program.to_string_lossy());
        keys::with_program(&inside, "nada");
        keys::with_program(&plain, &program.to_string_lossy());

        let forgotten = forget_tray_icon(&program);
        let left = (keys::exists(&stubborn), keys::exists(&plain));
        for key in [&inside, &stubborn, &plain] {
            keys::remove(key);
        }
        assert_eq!(forgotten, Ok(()), "un usuario impide desinstalar");
        assert!(left.0, "tiene algo dentro: no se borra");
        assert!(!left.1, "la otra sí");
    }

    #[test]
    fn close_running_cierra_uno_propio_y_no_toca_otro_del_mismo_nombre() {
        let folder =
            std::env::temp_dir().join(format!("ReWALL-test-cerrar-{}", std::process::id()));
        let other = folder.join("otro");
        std::fs::create_dir_all(&other).unwrap();
        // `ping` espera sin ventana ni consola que abrir.
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let ping = system.join(r"System32\PING.EXE");
        let launch = |folder: &Path| {
            let program = folder.join("rewall-ui-prueba.exe");
            std::fs::copy(&ping, &program).unwrap();
            let child = std::process::Command::new(&program)
                .args(["-n", "60", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            (program, child)
        };
        let (program, mut mine) = launch(&folder);
        let (_, mut theirs) = launch(&other);
        assert_eq!(close_running(&program, Duration::from_millis(100)), Ok(1));
        assert!(mine.wait().is_ok());
        assert!(
            theirs.try_wait().unwrap().is_none(),
            "el de otra carpeta sigue"
        );
        theirs.kill().unwrap();
        theirs.wait().unwrap();
        let _ = std::fs::remove_dir_all(&folder);
    }
}
