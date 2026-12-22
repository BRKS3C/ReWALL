//! Lo que dice el token de un proceso: de quién es, en qué sesión está y si está elevado.

use std::mem::size_of;
use std::os::windows::io::{FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{ERROR_INVALID_SID, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, SECURITY_MAX_SID_SIZE, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS,
    TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenSessionId, TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::Result;

use crate::handle::raw;
use crate::sid;

/// El token de un proceso, abierto para consultarlo.
pub(crate) struct Token(OwnedHandle);

/// Un [`TOKEN_USER`] con sitio para el SID más largo, que Windows escribe justo detrás.
#[repr(C)]
struct UserBuffer {
    user: TOKEN_USER,
    sid: [u8; SECURITY_MAX_SID_SIZE as usize],
}

impl Token {
    /// El del proceso `process`, abierto al menos con `PROCESS_QUERY_LIMITED_INFORMATION`.
    pub(crate) fn of(process: &OwnedHandle) -> Result<Self> {
        // SAFETY: el handle es válido mientras viva `process`.
        unsafe { Self::open(raw(process)) }
    }

    /// El de este proceso.
    pub(crate) fn of_this_process() -> Result<Self> {
        // SAFETY: `GetCurrentProcess` da un pseudo-handle que siempre vale y no se cierra.
        unsafe { Self::open(GetCurrentProcess()) }
    }

    /// # Safety
    /// `process` es el handle de un proceso y vale durante la llamada.
    unsafe fn open(process: HANDLE) -> Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: `process` lo garantiza quien llama; `token` es una salida válida.
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }?;
        // SAFETY: el handle lo acaba de abrir `OpenProcessToken` y nadie más lo cierra.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(token.0) }))
    }

    /// Rellena `out` con `class`.
    ///
    /// # Safety
    /// `class` escribe en `out` datos de un tipo que vale con cualquier contenido, y `out` tiene su
    /// alineación.
    unsafe fn query<T>(&self, class: TOKEN_INFORMATION_CLASS, out: &mut T) -> Result<()> {
        let mut returned = 0u32;
        // SAFETY: el token está abierto con `TOKEN_QUERY`; `out` es nuestro y se pasa su tamaño, que
        // Windows no sobrepasa.
        unsafe {
            GetTokenInformation(
                raw(&self.0),
                class,
                Some((&raw mut *out).cast()),
                u32::try_from(size_of::<T>()).unwrap_or(0),
                &mut returned,
            )
        }
    }

    /// `true` si es de un administrador con el UAC aceptado (o de SYSTEM).
    pub(crate) fn is_elevated(&self) -> Result<bool> {
        let mut elevation = TOKEN_ELEVATION::default();
        // SAFETY: `TokenElevation` escribe un TOKEN_ELEVATION, que es un número.
        unsafe { self.query(TokenElevation, &mut elevation) }?;
        Ok(elevation.TokenIsElevated != 0)
    }

    pub(crate) fn session(&self) -> Result<u32> {
        let mut session = 0u32;
        // SAFETY: `TokenSessionId` escribe un u32.
        unsafe { self.query(TokenSessionId, &mut session) }?;
        Ok(session)
    }

    /// El SID del usuario (`S-1-5-21-…`).
    pub(crate) fn user(&self) -> Result<String> {
        let mut buffer = UserBuffer {
            user: TOKEN_USER::default(),
            sid: [0; SECURITY_MAX_SID_SIZE as usize],
        };
        // SAFETY: `TokenUser` escribe un TOKEN_USER y, detrás, el SID al que apunta: los dos caben en
        // `buffer`, que admite cualquier contenido.
        unsafe { self.query(TokenUser, &mut buffer) }?;
        // SAFETY: Windows dejó en `Sid` un puntero al SID, que está dentro de `buffer`, aún vivo.
        unsafe { sid::to_text(buffer.user.User.Sid) }.ok_or_else(|| ERROR_INVALID_SID.into())
    }
}

/// `true` si el token del proceso está elevado (administrador con el UAC aceptado, o la tarea
/// `\Claude\AdminRunner`). Si no se puede consultar, `false`: nunca se da por elevado.
pub fn is_elevated() -> bool {
    Token::of_this_process()
        .and_then(|token| token.is_elevated())
        .unwrap_or(false)
}
