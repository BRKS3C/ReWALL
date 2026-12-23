//! Lo que dice el token de un proceso: de quién es, en qué sesión está y si está elevado.

use std::mem::{offset_of, size_of};
use std::os::windows::io::{FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_INVALID_SID, HANDLE};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, IsWellKnownSid, RevertToSelf,
    SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_GROUPS,
    TOKEN_INFORMATION_CLASS, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER, TokenElevation,
    TokenGroups, TokenIntegrityLevel, TokenSessionId, TokenUser, WinBuiltinAdministratorsSid,
};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};
use windows::core::Result;

use crate::handle::raw;
use crate::sid;

/// `SE_GROUP_ENABLED` y `SE_GROUP_USE_FOR_DENY_ONLY`.
const GROUP_ENABLED: u32 = 0x4;
const GROUP_DENY_ONLY: u32 = 0x10;
/// Lo más que se acepta que ocupen los grupos de un token: Windows admite unos mil.
const MAX_GROUPS_BYTES: usize = 256 * 1024;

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

    /// El de quien abrió el otro extremo de `pipe`, que es el extremo del servidor. Windows solo lo da
    /// después de haber leído algo de él, y no lo da si el cliente no deja saber quién es.
    pub(crate) fn of_pipe_client(pipe: &OwnedHandle) -> Result<Self> {
        // SAFETY: el handle es de un pipe abierto; el hilo deja de suplantar antes de volver.
        unsafe { ImpersonateNamedPipeClient(raw(pipe)) }?;
        let mut token = HANDLE::default();
        // SAFETY: la salida es válida. Se abre con la identidad del proceso, no con la suplantada.
        let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
        // SAFETY: sin punteros. Si fallara, el hilo seguiría con los permisos del cliente, nunca con
        // más, y el error hace que se suelte la conexión y termine.
        let reverted = unsafe { RevertToSelf() };
        opened?;
        // SAFETY: lo acaba de abrir `OpenThreadToken` y nadie más lo cierra.
        let token = Self(unsafe { OwnedHandle::from_raw_handle(token.0) });
        reverted?;
        Ok(token)
    }

    /// `true` si es de un administrador con el UAC aceptado (o de SYSTEM).
    pub(crate) fn is_elevated(&self) -> Result<bool> {
        let mut elevation = TOKEN_ELEVATION::default();
        // SAFETY: `TokenElevation` escribe un TOKEN_ELEVATION, que es un número.
        unsafe { self.query(TokenElevation, &mut elevation) }?;
        Ok(elevation.TokenIsElevated != 0)
    }

    /// `true` si tiene el grupo Administradores activado: un administrador con el UAC aceptado, o
    /// SYSTEM. [`Self::is_elevated`] también es `true` con otros grupos, como Operadores de copia, y
    /// en un administrador sin elevar el grupo está, pero solo para denegar.
    pub(crate) fn is_administrator(&self) -> Result<bool> {
        let mut needed = 0u32;
        // SAFETY: sin memoria de salida: solo pregunta cuánto ocupa, y por eso falla.
        let _ = unsafe { GetTokenInformation(raw(&self.0), TokenGroups, None, 0, &mut needed) };
        let size = usize::try_from(needed).unwrap_or(usize::MAX);
        if size < size_of::<TOKEN_GROUPS>() || size > MAX_GROUPS_BYTES {
            return Err(ERROR_INVALID_DATA.into());
        }
        // De `u64` para que quede alineada como TOKEN_GROUPS, que lleva punteros.
        let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
        // SAFETY: `buffer` es nuestro y mide al menos `needed`, que es lo que se le dice a Windows.
        unsafe {
            GetTokenInformation(
                raw(&self.0),
                TokenGroups,
                Some(buffer.as_mut_ptr().cast()),
                needed,
                &mut needed,
            )
        }?;
        let groups = buffer.as_ptr().cast::<TOKEN_GROUPS>();
        // SAFETY: Windows ha escrito un TOKEN_GROUPS al principio de `buffer`, alineado.
        let count = unsafe { (&raw const (*groups).GroupCount).read() };
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        let room = size.saturating_sub(offset_of!(TOKEN_GROUPS, Groups));
        if count > room / size_of::<SID_AND_ATTRIBUTES>() {
            return Err(ERROR_INVALID_DATA.into());
        }
        // SAFETY: igual que arriba; `Groups` es el primero de `count` elementos seguidos.
        let first = unsafe { (&raw const (*groups).Groups) }.cast::<SID_AND_ATTRIBUTES>();
        Ok((0..count).any(|i| {
            // SAFETY: `i < count`, y los `count` elementos caben en lo que escribió Windows.
            let group = unsafe { first.add(i).read() };
            let active =
                group.Attributes & GROUP_ENABLED != 0 && group.Attributes & GROUP_DENY_ONLY == 0;
            // SAFETY: el SID de un grupo del token apunta dentro de `buffer`, aún vivo.
            active && unsafe { IsWellKnownSid(group.Sid, WinBuiltinAdministratorsSid) }.as_bool()
        }))
    }

    /// El nivel de integridad: `0x1000` bajo, `0x2000` medio, `0x3000` alto.
    pub(crate) fn integrity(&self) -> Result<u32> {
        // Una TOKEN_MANDATORY_LABEL y, detrás, su SID. De `u64` para que quede alineada.
        let mut buffer = [0u64; 16];
        let mut needed = 0u32;
        // SAFETY: `buffer` es nuestro, alineado, y se dice su tamaño.
        unsafe {
            GetTokenInformation(
                raw(&self.0),
                TokenIntegrityLevel,
                Some(buffer.as_mut_ptr().cast()),
                u32::try_from(size_of_val(&buffer)).unwrap_or(0),
                &mut needed,
            )
        }?;
        // SAFETY: Windows ha escrito la etiqueta al principio de `buffer`, con su SID dentro de él.
        unsafe {
            let sid =
                (&raw const (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid).read();
            let count = *GetSidSubAuthorityCount(sid);
            let last = count.checked_sub(1).ok_or(ERROR_INVALID_DATA)?;
            Ok(*GetSidSubAuthority(sid, u32::from(last)))
        }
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

#[cfg(test)]
mod tests {
    use windows::Win32::Security::{CheckTokenMembership, CreateWellKnownSid, PSID};
    use windows::core::BOOL;

    use super::*;

    /// Lo mismo que dice Windows del token de este proceso, esté elevado o no.
    #[test]
    fn es_administrador_solo_quien_tiene_el_grupo_activado() {
        let mut sid = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let sid = PSID(sid.as_mut_ptr().cast());
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: cabe el SID más largo y `size` lo dice.
        unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(sid), &mut size) }
            .expect("se crea el SID");
        let mut member = BOOL::default();
        // SAFETY: sin token, pregunta por el de este hilo; el SID y la salida son válidos.
        unsafe { CheckTokenMembership(None, sid, &mut member) }.expect("se pregunta");
        let token = Token::of_this_process().expect("su token");
        assert_eq!(
            token.is_administrator().expect("sus grupos"),
            member.as_bool()
        );
    }
}
