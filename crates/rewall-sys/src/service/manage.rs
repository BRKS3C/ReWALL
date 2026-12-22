//! Crear, configurar, arrancar, parar y quitar un servicio. Exige administrador.

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use rewall_model::ProbeReason;
use windows::Win32::Foundation::{
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_CANNOT_ACCEPT_CTRL,
    ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::DELETE;
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ControlService, CreateServiceW, DeleteService, SC_ACTION,
    SC_ACTION_RESTART, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
    SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, SERVICE_CONFIG_SERVICE_SID_INFO, SERVICE_CONTROL_STOP,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_REQUIRED_PRIVILEGES_INFOW, SERVICE_RUNNING, SERVICE_SID_INFO,
    SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use super::error::ServiceError;
use crate::services::{self, ScHandle};
use crate::{wide, win32_error};

/// Cada cuánto se mira si ya ha arrancado, parado o desaparecido.
const POLL: Duration = Duration::from_millis(50);

/// Lo que puede hacer ReWALL con el servicio que abre.
const ACCESS: u32 = SERVICE_QUERY_STATUS
    | SERVICE_QUERY_CONFIG
    | SERVICE_CHANGE_CONFIG
    | SERVICE_START
    | SERVICE_STOP
    | DELETE.0;

/// Un servicio por crear. Siempre es LocalSystem, arranca con Windows y tiene su propio SID
/// (`S-1-5-80-…`), con el que se le puede dar acceso solo a él.
#[derive(Debug, Clone, Copy)]
pub struct NewService<'a> {
    /// También es el que enseña Windows en la lista de servicios.
    pub name: &'a str,
    pub description: &'a str,
    /// Con la ruta entera.
    pub program: &'a Path,
    /// Los servicios que tienen que estar en marcha antes.
    pub depends_on: &'a [&'a str],
    /// Los únicos privilegios que conserva de los de LocalSystem.
    pub privileges: &'a [&'a str],
    /// Lo que espera Windows para volver a arrancarlo la primera vez que falla, la segunda… La última
    /// vale para las siguientes.
    pub restart_after: &'a [Duration],
    /// Sin fallos este tiempo, se vuelve a la primera espera.
    pub healthy_after: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Stopped,
    Starting,
    Running,
    Stopping,
    /// En pausa, que ReWALL no usa.
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    /// 0 si no está en marcha.
    pub process: u32,
    /// Con qué terminó la última vez.
    pub exit_code: u32,
}

/// Un servicio que existe, abierto para manejarlo.
pub struct Service(ScHandle);

impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Service").finish_non_exhaustive()
    }
}

impl Service {
    /// `None` si no existe.
    pub fn open(name: &str) -> Result<Option<Self>, ServiceError> {
        Ok(services::open(name, ACCESS)?.map(Self))
    }

    /// Lo crea, parado y con lo que no admite otro momento. Falta [`Service::configure`].
    pub fn create(new: &NewService<'_>) -> Result<Self, ServiceError> {
        let name = services::wide_name(new.name)?;
        let command = text(&quoted(new.program)?)?;
        let depends_on = list(new.depends_on)?;
        let manager = services::manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        // SAFETY: `manager` está abierto con permiso para crear servicios. Los textos terminan en cero, y
        // la lista de dependencias en dos; todos viven durante la llamada. Sin cuenta, es LocalSystem.
        let service = unsafe {
            let handle = CreateServiceW(
                manager.raw(),
                PCWSTR(name.as_ptr()),
                PCWSTR(name.as_ptr()),
                ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                PCWSTR(command.as_ptr()),
                PCWSTR::null(),
                None,
                PCWSTR(depends_on.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
            )?;
            ScHandle::new(handle)
        };
        Ok(Self(service))
    }

    /// Le pone la descripción, los privilegios, el SID y lo que hace Windows si falla. Los privilegios y
    /// el SID valen desde que arranca.
    pub fn configure(&self, new: &NewService<'_>) -> Result<(), ServiceError> {
        let mut description_text = text(new.description)?;
        let mut privilege_list = list(new.privileges)?;
        let mut actions: Vec<SC_ACTION> = new
            .restart_after
            .iter()
            .map(|wait| SC_ACTION {
                Type: SC_ACTION_RESTART,
                Delay: u32::try_from(wait.as_millis()).unwrap_or(u32::MAX),
            })
            .collect();
        let description = SERVICE_DESCRIPTIONW {
            lpDescription: PWSTR(description_text.as_mut_ptr()),
        };
        let privileges = SERVICE_REQUIRED_PRIVILEGES_INFOW {
            pmszRequiredPrivileges: PWSTR(privilege_list.as_mut_ptr()),
        };
        let sid = SERVICE_SID_INFO {
            dwServiceSidType: SERVICE_SID_TYPE_UNRESTRICTED,
        };
        let failures = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: u32::try_from(new.healthy_after.as_secs()).unwrap_or(u32::MAX),
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: u32::try_from(actions.len()).unwrap_or(0),
            lpsaActions: actions.as_mut_ptr(),
        };
        // También si termina él con un error, no solo si se cae.
        let any_failure = SERVICE_FAILURE_ACTIONS_FLAG {
            fFailureActionsOnNonCrashFailures: BOOL(1),
        };
        // SAFETY: cada estructura es la que pide su nivel. Lo que apuntan (`description_text`,
        // `privilege_list` y `actions`) termina como pide Windows, que lo copia, y vive hasta el final de
        // la función.
        unsafe {
            self.set(SERVICE_CONFIG_DESCRIPTION, &description)?;
            self.set(SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &privileges)?;
            self.set(SERVICE_CONFIG_SERVICE_SID_INFO, &sid)?;
            self.set(SERVICE_CONFIG_FAILURE_ACTIONS, &failures)?;
            self.set(SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &any_failure)?;
        }
        Ok(())
    }

    /// # Safety
    /// `info` es la estructura que pide `level`, y lo que apunta sigue vivo durante la llamada.
    unsafe fn set<T>(&self, level: SERVICE_CONFIG, info: &T) -> windows::core::Result<()> {
        // SAFETY: lo garantiza quien llama; el servicio está abierto con SERVICE_CHANGE_CONFIG y, para
        // reiniciarlo si falla, con SERVICE_START.
        unsafe { ChangeServiceConfig2W(self.0.raw(), level, Some((&raw const *info).cast())) }
    }

    /// La orden que lo arranca, tal como está configurada.
    pub fn command(&self) -> Result<String, ServiceError> {
        Ok(services::command(&self.0)?)
    }

    pub fn status(&self) -> Result<Status, ServiceError> {
        let status = services::status(&self.0)?;
        Ok(Status {
            state: match status.dwCurrentState {
                SERVICE_STOPPED => State::Stopped,
                SERVICE_START_PENDING => State::Starting,
                SERVICE_RUNNING => State::Running,
                SERVICE_STOP_PENDING => State::Stopping,
                _ => State::Other,
            },
            process: status.dwProcessId,
            exit_code: status.dwWin32ExitCode,
        })
    }

    /// Lo arranca y espera como mucho `limit` a que esté en marcha. Si ya lo estaba, no hace nada.
    pub fn start(&self, limit: Duration) -> Result<(), ServiceError> {
        // SAFETY: el servicio está abierto con SERVICE_START, y sin argumentos.
        match unsafe { StartServiceW(self.0.raw(), None) } {
            Err(e) if e.code() == ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => {}
            other => other?,
        }
        let deadline = Instant::now() + limit;
        let status = self.wait_while(deadline, |state| state == State::Starting)?;
        match status.state {
            State::Running => Ok(()),
            _ => Err(ServiceError::Stopped(win32_error(WIN32_ERROR(
                status.exit_code,
            )))),
        }
    }

    /// Lo para y espera como mucho `limit` a que termine. Si ya lo estaba, no hace nada.
    pub fn stop(&self, limit: Duration) -> Result<(), ServiceError> {
        let deadline = Instant::now() + limit;
        let mut last = SERVICE_STATUS::default();
        loop {
            // SAFETY: el servicio está abierto con SERVICE_STOP, y `last` es una salida válida.
            let asked =
                unsafe { ControlService(self.0.raw(), SERVICE_CONTROL_STOP, &raw mut last) };
            match asked {
                Ok(()) => break,
                Err(e) if e.code() == ERROR_SERVICE_NOT_ACTIVE.to_hresult() => return Ok(()),
                // Está arrancando o ya se está parando.
                Err(e)
                    if e.code() == ERROR_SERVICE_CANNOT_ACCEPT_CTRL.to_hresult()
                        && Instant::now() < deadline =>
                {
                    thread::sleep(POLL);
                }
                Err(e) => return Err(e.into()),
            }
        }
        self.wait_while(deadline, |state| state != State::Stopped)?;
        Ok(())
    }

    fn wait_while(
        &self,
        deadline: Instant,
        waiting: impl Fn(State) -> bool,
    ) -> Result<Status, ServiceError> {
        loop {
            let status = self.status()?;
            if !waiting(status.state) {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(ServiceError::Timeout);
            }
            thread::sleep(POLL);
        }
    }

    /// Lo borra. Desaparece cuando se para y nadie lo tiene abierto: ver [`wait_gone`].
    pub fn delete(&self) -> Result<(), ServiceError> {
        // SAFETY: el servicio está abierto con DELETE.
        match unsafe { DeleteService(self.0.raw()) } {
            Err(e) if e.code() == ERROR_SERVICE_MARKED_FOR_DELETE.to_hresult() => Ok(()),
            other => Ok(other?),
        }
    }
}

/// Espera como mucho `limit` a que un servicio borrado desaparezca. `false` si sigue ahí.
pub fn wait_gone(name: &str, limit: Duration) -> Result<bool, ServiceError> {
    let deadline = Instant::now() + limit;
    while services::open(name, SERVICE_QUERY_STATUS)?.is_some() {
        if Instant::now() >= deadline {
            return Ok(false);
        }
        thread::sleep(POLL);
    }
    Ok(true)
}

/// La orden que ejecuta `program` y nada más: **entre comillas**, porque sin ellas Windows prueba antes
/// `C:\Program.exe`. Una ruta que no puede ir ahí tal cual (relativa, con comillas o con `%`, que Windows
/// cambiaría por una variable) da un error.
pub fn quoted(program: &Path) -> Result<String, ServiceError> {
    let path = program
        .to_str()
        .filter(|path| program.is_absolute() && !path.contains(['"', '%']))
        .ok_or(ProbeReason::BadPathElement)?;
    Ok(format!("\"{path}\""))
}

fn text(text: &str) -> Result<Vec<u16>, ServiceError> {
    Ok(wide(text).ok_or(ProbeReason::NulInPath)?)
}

/// Varios textos seguidos, cada uno terminado en cero, y otro cero al final.
fn list(items: &[&str]) -> Result<Vec<u16>, ServiceError> {
    let mut all = Vec::new();
    for item in items {
        all.extend(text(item)?);
    }
    all.push(0);
    if items.is_empty() {
        all.push(0);
    }
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn la_ruta_va_entre_comillas_o_no_va() {
        let path = Path::new(r"C:\Program Files\ReWALL\rewall-service.exe");
        assert_eq!(
            quoted(path).unwrap(),
            r#""C:\Program Files\ReWALL\rewall-service.exe""#
        );
        for bad in [
            r#"C:\a" -x "\b.exe"#,
            r"C:\%TEMP%\b.exe",
            r"carpeta\b.exe",
            "b.exe",
            "",
        ] {
            assert!(quoted(Path::new(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn las_listas_terminan_en_dos_ceros() {
        let units = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(list(&["ab", "c"]).unwrap(), units("ab\0c\0\0"));
        assert_eq!(list(&[]).unwrap(), units("\0\0"));
        assert!(list(&["a\0b"]).is_err());
    }

    #[test]
    fn un_nombre_que_no_vale_no_se_consulta() {
        for name in ["", r"a\b", "a/b", "a\0b"] {
            let error = Service::open(name).unwrap_err();
            assert_eq!(error, ServiceError::Other(ProbeReason::BadServiceName));
        }
    }
}
