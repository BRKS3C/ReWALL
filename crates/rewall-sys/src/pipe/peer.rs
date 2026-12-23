//! El proceso que hay al otro lado de una conexión.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_INVALID_DATA, WAIT_TIMEOUT};
use windows::Win32::System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeClientSessionId};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows::core::{PWSTR, Result};

use crate::MAX_NT_PATH;
use crate::handle::raw;
use crate::token::Token;

/// Quién es el cliente de una conexión, según Windows: nada de esto lo dice él.
///
/// El proceso queda abierto mientras dure la conexión, así que su número no puede pasar a otro. Entre
/// que el cliente conecta y el servidor lo abre hay un instante en el que sí podría: si no sigue en la
/// misma sesión, no se acepta, y lo que quede es el límite conocido de D11 (un programa del mismo
/// usuario).
#[derive(Debug)]
pub struct Peer {
    process: OwnedHandle,
    pid: u32,
    program: PathBuf,
    user_sid: String,
    elevated: bool,
    administrator: bool,
    session: u32,
}

impl Peer {
    /// El cliente conectado a `pipe`, el extremo del servidor.
    pub(super) fn of_client(pipe: &OwnedHandle) -> Result<Self> {
        let (mut pid, mut pipe_session) = (0u32, 0u32);
        // SAFETY: el pipe está abierto y las dos salidas son válidas.
        unsafe {
            GetNamedPipeClientProcessId(raw(pipe), &mut pid)?;
            GetNamedPipeClientSessionId(raw(pipe), &mut pipe_session)?;
        }
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        // SAFETY: sin punteros; el handle que devuelve es nuestro.
        let process = unsafe { OpenProcess(access, false, pid) }?;
        // SAFETY: lo acaba de abrir `OpenProcess` y nadie más lo cierra.
        let process = unsafe { OwnedHandle::from_raw_handle(process.0) };
        let token = Token::of(&process)?;
        let session = token.session()?;
        if session != pipe_session {
            return Err(ERROR_INVALID_DATA.into());
        }
        Ok(Self {
            pid,
            program: program_of(&process)?,
            user_sid: token.user()?,
            elevated: token.is_elevated()?,
            administrator: token.is_administrator()?,
            session,
            process,
        })
    }

    /// Contrasta lo que se supo por su número de proceso, que Windows puede haberle dado ya a otro, con
    /// el token de la propia conexión: el usuario tiene que ser el mismo, y solo es administrador si lo es
    /// según los dos. Solo después de haber leído algo de él.
    pub(super) fn confirm(&mut self, pipe: &OwnedHandle) -> Result<()> {
        let token = Token::of_pipe_client(pipe)?;
        if token.user()? != self.user_sid {
            return Err(ERROR_ACCESS_DENIED.into());
        }
        self.administrator = self.administrator && token.is_administrator()?;
        Ok(())
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Su ejecutable. Es texto: para saber si es la interfaz de ReWALL, [`Self::verify_ui`].
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// El SID de su usuario (`S-1-5-21-…`): de quién es lo que puede ver (D19).
    pub fn user_sid(&self) -> &str {
        &self.user_sid
    }

    /// Su token está elevado: el de un administrador con el UAC aceptado o el del sistema, pero también el de
    /// quien está en otros grupos con privilegios, como Operadores de copia. No basta para enseñarle lo de
    /// todos los usuarios (D19).
    pub fn is_elevated(&self) -> bool {
        self.elevated
    }

    /// Su token tiene el grupo Administradores activado (un administrador elevado, o SYSTEM): solo
    /// a él se le enseña lo de los programas de todos los usuarios (D19).
    pub fn is_administrator(&self) -> bool {
        self.administrator
    }

    /// Su sesión de Windows.
    pub fn session(&self) -> u32 {
        self.session
    }

    /// `false` si ha terminado, aunque haya dejado la conexión en manos de otro.
    pub(super) fn is_alive(&self) -> bool {
        // SAFETY: el proceso está abierto con `PROCESS_SYNCHRONIZE`; no se espera.
        unsafe { WaitForSingleObject(raw(&self.process), 0) == WAIT_TIMEOUT }
    }
}

/// El ejecutable de un proceso, con letra de unidad. Lo guarda Windows al crearlo: el proceso no lo
/// puede cambiar.
fn program_of(process: &OwnedHandle) -> Result<PathBuf> {
    let mut buffer = vec![0u16; MAX_NT_PATH + 1];
    let mut len = u32::try_from(buffer.len()).unwrap_or(0);
    // SAFETY: el proceso está abierto con `PROCESS_QUERY_LIMITED_INFORMATION`; `buffer` es nuestro y
    // `len` dice cuánto cabe. Windows deja en `len` lo que ha escrito, sin el cero.
    unsafe {
        QueryFullProcessImageNameW(
            raw(process),
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut len,
        )
    }?;
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    let path = buffer.get(..len).ok_or(ERROR_INVALID_DATA)?;
    Ok(OsString::from_wide(path).into())
}
