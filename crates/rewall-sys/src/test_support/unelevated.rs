//! Lanzar un programa **sin administrador** desde un test que sí lo tiene, sin avisos de UAC: el cliente
//! normal de un servidor elevado.
//!
//! Su token sale del de este proceso como el que da Windows a un administrador que no ha aceptado el UAC:
//! sin privilegios, con Administradores solo para denegar, con integridad media y con lo que cree a nombre
//! del usuario.

use std::io::{self, PipeReader};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::time::Duration;

use windows::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows::Win32::Security::{
    ACL, CreateRestrictedToken, CreateWellKnownSid, GetSecurityDescriptorDacl,
    ImpersonateLoggedOnUser, LUA_TOKEN, PSECURITY_DESCRIPTOR, PSID, RevertToSelf,
    SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_INFORMATION_CLASS,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenDefaultDacl, TokenIntegrityLevel, WinMediumLabelSid,
};
use windows::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess,
    OpenProcessToken, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows::core::{BOOL, PCWSTR, PWSTR};

use crate::handle::raw;
use crate::security::SecurityDescriptor;
use crate::token::Token;

/// Lo que se espera a que termine un proceso al soltarlo.
const EXIT_WAIT: Duration = Duration::from_secs(10);

/// Un proceso sin administrador, del mismo usuario y sesión. Al soltarlo se termina.
pub struct Unelevated {
    process: OwnedHandle,
    pid: u32,
}

impl Unelevated {
    /// Lanza `program`. Lo que escriba, también los errores, se lee del segundo valor, que se acaba
    /// cuando él termina.
    pub fn spawn(program: &Path, args: &[&str]) -> io::Result<(Self, PipeReader)> {
        let token = normal_user_token()?;
        let (reader, writer) = io::pipe()?;
        let output = HANDLE(writer.as_raw_handle());
        // SAFETY: `writer` está abierto y es nuestro.
        unsafe { SetHandleInformation(output, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT) }?;
        let startup = STARTUPINFOW {
            cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
            dwFlags: STARTF_USESTDHANDLES,
            hStdOutput: output,
            hStdError: output,
            ..STARTUPINFOW::default()
        };
        let application: Vec<u16> = program.as_os_str().encode_wide().chain([0]).collect();
        let mut command = command_line(program, args)?;
        let mut created = PROCESS_INFORMATION::default();
        // SAFETY: los dos textos terminan en cero y viven durante la llamada, que puede escribir en
        // `command`; `startup` lleva su tamaño y un handle abierto que hereda el hijo; `created` es una
        // salida válida. Sin entorno ni carpeta: los de este proceso.
        unsafe {
            CreateProcessAsUserW(
                Some(raw(&token)),
                PCWSTR(application.as_ptr()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                true,
                CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &startup,
                &mut created,
            )
        }?;
        // SAFETY: los dos handles los acaba de crear `CreateProcessAsUserW` y nadie más los cierra.
        let process = unsafe {
            drop(OwnedHandle::from_raw_handle(created.hThread.0));
            OwnedHandle::from_raw_handle(created.hProcess.0)
        };
        let child = Self {
            process,
            pid: created.dwProcessId,
        };
        Ok((child, reader))
    }

    pub fn id(&self) -> u32 {
        self.pid
    }

    /// Su código de salida, o `None` si no termina en `limit`.
    pub fn wait(&self, limit: Duration) -> Option<u32> {
        let millis = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: el proceso está abierto con todos los permisos.
        if unsafe { WaitForSingleObject(raw(&self.process), millis) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: igual, y `code` es una salida válida.
        unsafe { GetExitCodeProcess(raw(&self.process), &mut code) }.ok()?;
        Some(code)
    }

    /// Lo termina a la fuerza, como si se hubiera caído, y espera a que acabe.
    pub fn kill(&self) {
        // SAFETY: el proceso está abierto con todos los permisos. Si ya había terminado, da un error que
        // no importa.
        let _ = unsafe { TerminateProcess(raw(&self.process), 1) };
        self.wait(EXIT_WAIT);
    }
}

impl Drop for Unelevated {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Hace `work` en este hilo suplantando a este mismo usuario sin administrador: lo que abra lleva ese
/// token, aunque el proceso sea de un administrador.
pub fn impersonating<T>(work: impl FnOnce() -> T) -> io::Result<T> {
    let token = normal_user_token()?;
    // SAFETY: el token está abierto, y se deja de suplantar antes de volver.
    unsafe { ImpersonateLoggedOnUser(raw(&token)) }?;
    let done = work();
    // SAFETY: sin punteros.
    unsafe { RevertToSelf() }?;
    Ok(done)
}

/// El token de este usuario sin administrador.
fn normal_user_token() -> io::Result<OwnedHandle> {
    let mut own = HANDLE::default();
    let access = TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT;
    // SAFETY: `GetCurrentProcess` da un pseudo-handle que siempre vale; `own` es una salida válida.
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut own) }?;
    // SAFETY: lo acaba de abrir `OpenProcessToken` y nadie más lo cierra.
    let own = unsafe { OwnedHandle::from_raw_handle(own.0) };
    let mut token = HANDLE::default();
    // SAFETY: `own` está abierto con `TOKEN_DUPLICATE`; sin listas; `token` es una salida válida.
    unsafe { CreateRestrictedToken(raw(&own), LUA_TOKEN, None, None, None, &mut token) }?;
    // SAFETY: lo acaba de crear `CreateRestrictedToken` y nadie más lo cierra.
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };

    // De 32 bits, por la alineación de un SID.
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut bytes = u32::try_from(size_of_val(&sid)).unwrap_or(0);
    let medium = PSID(sid.as_mut_ptr().cast());
    // SAFETY: `sid` es nuestro, está alineado y se pasa su tamaño.
    unsafe { CreateWellKnownSid(WinMediumLabelSid, None, Some(medium), &mut bytes) }?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: medium,
            Attributes: SE_GROUP_INTEGRITY.unsigned_abs(),
        },
    };
    // SAFETY: es la estructura que pide ese dato, y apunta a un SID vivo.
    unsafe { set(&token, TokenIntegrityLevel, &label) }?;

    // La ACL de lo que cree el proceso, también él mismo. La que hereda es la del administrador, y no
    // podría ni abrir lo suyo.
    let user = Token::of_this_process()?.user()?;
    let security = SecurityDescriptor::from_sddl(&format!("D:(A;;GA;;;{user})(A;;GA;;;SY)"))?;
    let descriptor = PSECURITY_DESCRIPTOR(security.attributes().lpSecurityDescriptor);
    let (mut present, mut defaulted) = (BOOL(0), BOOL(0));
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: el descriptor vive mientras viva `security`, y las tres salidas son válidas.
    unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }?;
    let dacl = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
    // SAFETY: es la estructura que pide ese dato, y apunta a una ACL que vive en `security`.
    unsafe { set(&token, TokenDefaultDacl, &dacl) }?;
    Ok(token)
}

/// # Safety
/// `value` es la estructura que pide `class`, y lo que apunta sigue vivo. `token` está abierto con
/// `TOKEN_ADJUST_DEFAULT`.
unsafe fn set<T>(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS, value: &T) -> io::Result<()> {
    let bytes = u32::try_from(size_of::<T>()).unwrap_or(0);
    // SAFETY: lo garantiza quien llama; se pasa el tamaño de `value`.
    unsafe { SetTokenInformation(raw(token), class, (&raw const *value).cast(), bytes) }?;
    Ok(())
}

/// Cada parte entre comillas. Lo que llevaría escapes no se admite: aquí no hace falta.
fn command_line(program: &Path, args: &[&str]) -> io::Result<Vec<u16>> {
    let mut line = Vec::new();
    for part in std::iter::once(program.as_os_str()).chain(args.iter().map(std::ffi::OsStr::new)) {
        let part: Vec<u16> = part.encode_wide().collect();
        let escaped = |unit: &u16| *unit == 0 || *unit == u16::from(b'"');
        if part.iter().any(escaped) || part.last() == Some(&u16::from(b'\\')) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        if !line.is_empty() {
            line.push(u16::from(b' '));
        }
        line.push(u16::from(b'"'));
        line.extend(part);
        line.push(u16::from(b'"'));
    }
    line.push(0);
    Ok(line)
}
