//! Firma digital (Authenticode) de un ejecutable, con `WinVerifyTrust`.
//!
//! - **Sin interfaz**: `WTD_UI_NONE` y la ventana `INVALID_HANDLE_VALUE` (no hay usuario al que
//!   preguntar).
//! - **Sin conexiones de red**: no se comprueba la revocación (`WTD_REVOKE_NONE` y
//!   `WTD_REVOCATION_CHECK_NONE`) y la cadena de certificados se construye solo con lo que ya
//!   está en el equipo (`WTD_CACHE_ONLY_URL_RETRIEVAL`: no descarga certificados intermedios ni
//!   listas). ReWALL no se conecta a nada.
//! - Primero la firma **incrustada**. Si no la hay, la de **catálogo**: muchos ejecutables de
//!   Windows (`cmd.exe`) no llevan firma dentro, sino que su resumen (*hash*) está en un
//!   catálogo firmado de `%SystemRoot%\System32\CatRoot`. Se busca con
//!   `CryptCATAdminEnumCatalogFromHash` (SHA-256 y, si no, SHA-1) y se verifica el catálogo
//!   con `WTD_CHOICE_CATALOG`. El firmante es el del catálogo (`Microsoft Windows`).
//! - El firmante es el nombre simple del certificado que firma (`CertGetNameStringW`). Para
//!   decir si dos archivos son del mismo firmante no basta: ver [`SignerId`].
//! - **Solo raíces del equipo**: `WinVerifyTrust` también acepta cadenas que acaban en una raíz
//!   de `CurrentUser\Root`, un almacén que cambia cualquier programa de la cuenta (hallazgo
//!   F-49de038701). Si la verificación sale bien, cada cadena del firmante tiene que acabar en
//!   un certificado del almacén `Root` de la máquina (`LocalMachine\Root`, que también trae las
//!   raíces de terceros de `AuthRoot`); si no, la firma no es válida. Lo mismo las de sus
//!   **contrafirmas** (los sellos de tiempo), que deciden con qué fecha se mira la del firmante
//!   (F-49de038701).
//! - **La caducidad no la decide el usuario**: los ajustes de WinTrust de su `HKCU` pueden decir
//!   que se ignore. Tras el éxito, ninguna de esas cadenas puede tener un certificado fuera de
//!   plazo en la fecha con la que Windows la construyó (la del sello de tiempo, o ahora)
//!   (X-b6b8fb1f95).
//!
//! - **Desde el handle**: el archivo ya está abierto sin seguir enlaces (`files.rs`), y
//!   `WinVerifyTrust` y `CryptCATAdminCalcHashFromFileHandle2` lo leen de ese handle (`hFile`,
//!   `hMemberFile`), sin volver a abrir la ruta. La ruta se les pasa solo para nombrarlo: los
//!   tests les dan una que no existe y otra con un oplock puesto, que se rompería si la abrieran.
//! - **Solo ejecutables (PE)**: Windows elige el SIP (el que sabe leer la firma de cada tipo de
//!   archivo) por el contenido. El de PE lee la firma del handle, pero no todos: el de MSI la lee
//!   abriendo el archivo por su nombre, y el nombre puede ser ya un enlace a `\\atacante\recurso`
//!   (hallazgos F-0b89bb2e65 y X-ebf7ebaeff). Con un archivo que no es PE no se llama a Windows,
//!   ni para la firma incrustada ni para la de catálogo: "no se sabe".
//!
//! Los archivos de más de [`MAX_SIGNED_FILE`] no se comprueban: hay que leerlos enteros para
//! calcular su resumen.

use std::fmt::Write as _;

use rewall_model::{Signature, SignatureReason, SignatureSource, WindowsCode, WindowsError};
use windows::Win32::Foundation::{
    CERT_E_EXPIRED, HANDLE, HWND, INVALID_HANDLE_VALUE, TRUST_E_NOSIGNATURE,
    TRUST_E_PROVIDER_UNKNOWN, TRUST_E_SUBJECT_FORM_UNKNOWN,
};
use windows::Win32::Security::Cryptography::Catalog::{
    CATALOG_INFO, CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext,
};
use windows::Win32::Security::Cryptography::{
    BCRYPT_SHA256_ALGORITHM, CERT_CHAIN_CONTEXT, CERT_CONTEXT, CERT_CONTROL_STORE_FLAGS,
    CERT_FIND_EXISTING, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_OPEN_STORE_FLAGS,
    CERT_QUERY_ENCODING_TYPE, CERT_SIMPLE_CHAIN, CERT_STORE_CTRL_RESYNC,
    CERT_STORE_OPEN_EXISTING_FLAG, CERT_STORE_PROV_SYSTEM_W, CERT_STORE_READONLY_FLAG,
    CERT_SYSTEM_STORE_LOCAL_MACHINE, CERT_TRUST_IS_NOT_TIME_VALID, CertCloseStore,
    CertControlStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
    CertOpenStore, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
};
use windows::Win32::Security::WinTrust::{
    DRIVER_ACTION_VERIFY, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTD_UICONTEXT_EXECUTE,
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
};
use windows::Win32::Storage::FileSystem::{FILE_BEGIN, GetFileSizeEx, SetFilePointerEx};
use windows::core::{HRESULT, PCWSTR, w};

use crate::files::OwnedHandle;
use crate::{clean_text, pe};

/// Tamaño máximo de un archivo cuya firma se comprueba (512 MiB).
pub(crate) const MAX_SIGNED_FILE: i64 = 512 << 20;

/// Lo más largo que puede ser un resumen (SHA-512).
const MAX_HASH: usize = 64;

/// Lo más largo que se lee del nombre del firmante.
const MAX_SIGNER: usize = 1024;

/// Qué dijo `WinVerifyTrust`.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Firmado; `Ok` si la firma es válida (con quién la firmó, si se pudo leer), si no, el
    /// motivo.
    Signed {
        signer: Option<String>,
        result: Result<Option<SignerId>, SignatureReason>,
    },
    /// No hay firma de este tipo.
    NoSignature,
    /// No se pudo comprobar.
    Error(SignatureReason),
}

/// Lo que significa el código de `WinVerifyTrust`.
fn classify(status: HRESULT) -> Result<(), Classified> {
    if status.is_ok() {
        return Ok(());
    }
    if status == TRUST_E_NOSIGNATURE
        || status == TRUST_E_SUBJECT_FORM_UNKNOWN
        || status == TRUST_E_PROVIDER_UNKNOWN
    {
        return Err(Classified::NoSignature);
    }
    // Errores de Win32 (`0x8007…`: acceso denegado, archivo que no se puede leer…): no dicen
    // nada de la firma.
    if (status.0 as u32) >> 16 == 0x8007 {
        return Err(Classified::Error);
    }
    Err(Classified::Invalid)
}

#[derive(Debug, PartialEq, Eq)]
enum Classified {
    NoSignature,
    Invalid,
    Error,
}

/// Un `HRESULT`, con el mensaje que le da Windows.
fn hresult_error(status: HRESULT) -> WindowsError {
    WindowsError {
        code: WindowsCode::Hresult(status.0 as u32),
        message: status.message().trim().to_owned(),
    }
}

/// Cierra el estado que deja `WinVerifyTrust` con `WTD_STATEACTION_VERIFY`. Hay que hacerlo
/// siempre, también si la verificación falló.
struct TrustState<'a> {
    data: &'a mut WINTRUST_DATA,
}

/// Lo más que se mira de una cadena: cadenas simples y certificados en cada una.
const MAX_CHAINS: usize = 16;
const MAX_ELEMENTS: usize = 32;

/// Lo más que se mira de contrafirmas del firmante (normalmente, una).
const MAX_COUNTERSIGNERS: usize = 8;

impl TrustState<'_> {
    /// Los contextos de cadena que construyó Windows para el primer firmante (el primero) y para
    /// cada una de sus contrafirmas. `None` si falta alguno. Viven lo que el estado.
    fn chain_contexts(&self) -> Option<Vec<&CERT_CHAIN_CONTEXT>> {
        let state = self.data.hWVTStateData;
        if state.is_invalid() {
            return None;
        }
        // SAFETY: `state` es el `hWVTStateData` de una verificación que aún no se ha cerrado (se
        // cierra al soltar `self`, que está prestado).
        let provider = unsafe { WTHelperProvDataFromStateData(state) };
        if provider.is_null() {
            return None;
        }
        // SAFETY: `provider` lo acaba de dar Windows para ese estado, que sigue abierto.
        let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
        if signer.is_null() {
            return None;
        }
        // SAFETY: `signer` no es nulo y pertenece al estado, que sigue abierto.
        let signer = unsafe { &*signer };
        let count = usize::try_from(signer.csCounterSigners).ok()?;
        let counters = match count {
            0 => &[][..],
            _ if signer.pasCounterSigners.is_null() || count > MAX_COUNTERSIGNERS => return None,
            // SAFETY: `pasCounterSigners` tiene `csCounterSigners` estructuras del mismo estado.
            _ => unsafe { std::slice::from_raw_parts(signer.pasCounterSigners, count) },
        };
        std::iter::once(signer)
            .chain(counters)
            // SAFETY: si no es nulo, es el contexto de cadena de ese firmante, que vive lo que
            // el estado.
            .map(|signer| unsafe { signer.pChainContext.as_ref() })
            .collect()
    }

    /// Las cadenas de todos esos contextos, cada una del certificado a aquel en el que confía: la
    /// primera, del que firma a su raíz.
    fn chains<'a>(
        &'a self,
        contexts: &[&'a CERT_CHAIN_CONTEXT],
    ) -> Option<Vec<Vec<&'a CERT_CONTEXT>>> {
        let mut all: Vec<&CERT_SIMPLE_CHAIN> = Vec::new();
        for context in contexts {
            // SAFETY: `rgpChain` tiene `cChain` punteros a cadenas simples del mismo estado.
            let chains = unsafe { pointers(context.rgpChain, context.cChain, MAX_CHAINS) }?;
            all.extend(chains);
        }
        all.into_iter()
            .map(|chain| {
                // SAFETY: `rgpElement` tiene `cElement` punteros a elementos del mismo estado.
                let elements = unsafe { pointers(chain.rgpElement, chain.cElement, MAX_ELEMENTS) }?;
                elements
                    .into_iter()
                    .map(|element| {
                        let cert = element.pCertContext;
                        // SAFETY: si no es nulo, es el certificado del elemento, del mismo estado.
                        (!cert.is_null()).then(|| unsafe { &*cert })
                    })
                    .collect()
            })
            .collect()
    }
}

/// Los `count` elementos a los que apunta un array de punteros de Windows. `None` si no hay
/// ninguno, si son más de `max` o si alguno es nulo.
///
/// # Safety
///
/// Si `array` no es nulo, tiene que apuntar a `count` punteros que, si no son nulos, apuntan a
/// valores `T` válidos durante `'a`.
unsafe fn pointers<'a, T>(array: *mut *mut T, count: u32, max: usize) -> Option<Vec<&'a T>> {
    let count = usize::try_from(count).ok()?;
    if array.is_null() || count == 0 || count > max {
        return None;
    }
    // SAFETY: lo garantiza quien llama: `array` apunta a `count` punteros.
    let items = unsafe { std::slice::from_raw_parts(array, count) };
    items
        .iter()
        // SAFETY: lo garantiza quien llama: los punteros no nulos apuntan a valores válidos.
        .map(|&item| (!item.is_null()).then(|| unsafe { &*item }))
        .collect()
}

impl Drop for TrustState<'_> {
    fn drop(&mut self) {
        self.data.dwStateAction = WTD_STATEACTION_CLOSE;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `data` es la misma estructura de la verificación, con sus punteros aún vivos
        // (los guarda quien llamó a `verify`); con CLOSE, Windows solo libera `hWVTStateData`.
        let _ = unsafe {
            WinVerifyTrust(
                HWND(INVALID_HANDLE_VALUE.0),
                &mut action,
                std::ptr::from_mut::<WINTRUST_DATA>(self.data).cast(),
            )
        };
    }
}

/// Verifica una firma sin interfaz ni red. `choice` y `subject` dicen qué se verifica (un
/// archivo o un miembro de un catálogo); lo que apunta `subject` tiene que vivir hasta que
/// vuelva la función.
fn verify(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0, roots: &Roots) -> Outcome {
    let mut data = WINTRUST_DATA {
        cbStruct: struct_size::<WINTRUST_DATA>(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUIContext: WTD_UICONTEXT_EXECUTE,
        ..WINTRUST_DATA::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data` es nuestra y está bien formada (tamaño, unión y su puntero, que el
    // llamante mantiene vivo); `action` es un GUID nuestro. La ventana INVALID_HANDLE_VALUE y
    // WTD_UI_NONE hacen que no se muestre nada.
    let status = HRESULT(unsafe {
        WinVerifyTrust(
            HWND(INVALID_HANDLE_VALUE.0),
            &mut action,
            std::ptr::from_mut(&mut data).cast(),
        )
    });
    let state = TrustState { data: &mut data };
    match classify(status) {
        Ok(()) => {
            let signer = signer_name(state.data.hWVTStateData);
            // Windows también acepta las raíces del usuario (F-49de038701): cada cadena, también
            // las de los sellos de tiempo, tiene que acabar en una del equipo.
            let Some(contexts) = state.chain_contexts() else {
                return Outcome::Error(SignatureReason::NoChain);
            };
            // Los ajustes del usuario pueden hacer que Windows ignore la caducidad
            // (X-b6b8fb1f95): la cadena la apunta igual.
            let expired = contexts
                .iter()
                .any(|chain| chain.TrustStatus.dwErrorStatus & CERT_TRUST_IS_NOT_TIME_VALID != 0);
            match state.chains(&contexts) {
                None => Outcome::Error(SignatureReason::NoChain),
                Some(chains) if !chains.iter().all(|chain| roots.contains_root_of(chain)) => {
                    Outcome::Signed {
                        signer,
                        result: Err(SignatureReason::UserRoot),
                    }
                }
                Some(_) if expired => Outcome::Signed {
                    signer,
                    result: Err(SignatureReason::Windows(hresult_error(CERT_E_EXPIRED))),
                },
                Some(chains) => Outcome::Signed {
                    signer,
                    result: Ok(SignerId::of(&chains)),
                },
            }
        }
        Err(Classified::Invalid) => Outcome::Signed {
            signer: signer_name(state.data.hWVTStateData),
            result: Err(SignatureReason::Windows(hresult_error(status))),
        },
        Err(Classified::NoSignature) => Outcome::NoSignature,
        Err(Classified::Error) => Outcome::Error(SignatureReason::Windows(hresult_error(status))),
    }
}

/// El nombre del certificado del primer firmante que deja `WinVerifyTrust` en su estado.
fn signer_name(state: HANDLE) -> Option<String> {
    if state.is_invalid() {
        return None;
    }
    // SAFETY: `state` es el `hWVTStateData` de una verificación que aún no se ha cerrado.
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return None;
    }
    // SAFETY: `provider` lo acaba de dar Windows para ese estado, que sigue abierto.
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
    if signer.is_null() {
        return None;
    }
    // SAFETY: `signer` no es nulo y pertenece al estado, que sigue abierto.
    let signer = unsafe { &*signer };
    if signer.csCertChain == 0 || signer.pasCertChain.is_null() {
        return None;
    }
    // SAFETY: la cadena tiene `csCertChain` (al menos un) elementos; el primero es el
    // certificado que firma.
    let cert = unsafe { (*signer.pasCertChain).pCert };
    if cert.is_null() {
        return None;
    }
    let mut buf = vec![0u16; MAX_SIGNER];
    // SAFETY: `cert` es un `CERT_CONTEXT` válido mientras siga abierto el estado; el crate pasa
    // el puntero y la longitud de `buf`, que es nuestro, y Windows escribe como mucho eso (con
    // el cero, cortando si no cabe).
    let n = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(buf.as_mut_slice()),
        )
    };
    let n = usize::try_from(n).ok()?.min(buf.len());
    // `n` cuenta el cero final; 1 es un nombre vacío.
    let name = String::from_utf16_lossy(&buf[..n.saturating_sub(1)]);
    clean_text(&name)
}

fn struct_size<T>() -> u32 {
    u32::try_from(std::mem::size_of::<T>()).unwrap_or(u32::MAX)
}

/// Vuelve al principio del archivo: el handle es compartido y otra lectura pudo moverlo.
fn rewind(file: &OwnedHandle) -> Result<(), WindowsError> {
    // SAFETY: el handle es válido mientras viva `file`; sin posición de salida.
    unsafe { SetFilePointerEx(file.raw(), 0, None, FILE_BEGIN) }
        .map_err(|e| hresult_error(e.code()))
}

/// La firma incrustada en el archivo. `name` solo lo nombra: se lee de `file`.
fn embedded(name: PCWSTR, file: &OwnedHandle, roots: &Roots) -> Outcome {
    if let Err(error) = rewind(file) {
        return Outcome::Error(SignatureReason::Windows(error));
    }
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: struct_size::<WINTRUST_FILE_INFO>(),
        pcwszFilePath: name,
        hFile: file.raw(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    verify(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut info }, roots)
}

/// Un almacén de certificados abierto para leer; se cierra al soltarlo.
struct Roots(HCERTSTORE);

impl Roots {
    /// Las raíces en las que confía el equipo: el almacén `Root` de la máquina
    /// (`LocalMachine\Root`). Trae también las de directiva de grupo, las de empresa y las de
    /// terceros (`AuthRoot`), que solo cambia un administrador; no las de `CurrentUser\Root`.
    fn machine() -> Result<Self, SignatureReason> {
        Self::system(CERT_SYSTEM_STORE_LOCAL_MACHINE, w!("Root"))
    }

    /// El almacén de sistema `name` de `location` (la máquina o el usuario), para leer.
    fn system(location: u32, name: PCWSTR) -> Result<Self, SignatureReason> {
        let flags = CERT_OPEN_STORE_FLAGS(location)
            | CERT_STORE_READONLY_FLAG
            | CERT_STORE_OPEN_EXISTING_FLAG;
        // SAFETY: proveedor de sistema con el nombre del almacén, una cadena terminada en cero
        // que vive durante la llamada; solo para leer. El almacén pasa enseguida a `Roots`, que
        // lo cierra.
        unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                flags,
                Some(name.as_ptr().cast()),
            )
        }
        .map(Self)
        .map_err(|e| SignatureReason::RootStore {
            error: hresult_error(e.code()),
        })
    }

    /// `true` si el último certificado de la cadena (aquel en el que confía Windows) está en
    /// este almacén. Si no está, se vuelve a leer antes de decir que no: Windows instala las
    /// raíces de `AuthRoot` la primera vez que hacen falta, también durante la verificación, y
    /// lo abierto antes no las ve.
    fn contains_root_of(&self, chain: &[&CERT_CONTEXT]) -> bool {
        let Some(root) = chain.last() else {
            return false;
        };
        if self.contains(root) {
            return true;
        }
        // SAFETY: el almacén es válido mientras viva `self`; `CERT_STORE_CTRL_RESYNC` no lleva
        // parámetros. Si no se puede (un almacén en memoria), queda como estaba.
        let _ = unsafe {
            CertControlStore(
                self.0,
                CERT_CONTROL_STORE_FLAGS(0),
                CERT_STORE_CTRL_RESYNC,
                None,
            )
        };
        self.contains(root)
    }

    /// `true` si hay en el almacén un certificado idéntico a `root`.
    fn contains(&self, root: &CERT_CONTEXT) -> bool {
        // SAFETY: el almacén es válido mientras viva `self`; `root` es un certificado válido
        // (prestado). Se busca una copia idéntica, sin buscar después de otra.
        let found = unsafe {
            CertFindCertificateInStore(
                self.0,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_EXISTING,
                Some(std::ptr::from_ref::<CERT_CONTEXT>(root).cast()),
                None,
            )
        };
        if found.is_null() {
            return false;
        }
        // SAFETY: Windows dio este contexto para nosotros; se libera una vez.
        let _ = unsafe { CertFreeCertificateContext(Some(found)) };
        true
    }

    /// Un equipo que solo confía en la raíz del equipo cuyo nombre lleva `subject`.
    #[cfg(test)]
    fn only(subject: PCWSTR) -> Self {
        use windows::Win32::Security::Cryptography::{
            CERT_FIND_SUBJECT_STR_W, CERT_STORE_ADD_ALWAYS, CertAddCertificateContextToStore,
        };
        let machine = Self::machine().expect("el almacén del equipo");
        let only = Self::empty();
        // SAFETY: el almacén está abierto y `subject` termina en cero.
        let found = unsafe {
            CertFindCertificateInStore(
                machine.0,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_STR_W,
                Some(subject.0.cast()),
                None,
            )
        };
        assert!(!found.is_null(), "la raíz está en el equipo");
        // SAFETY: el almacén en memoria y el certificado son válidos.
        unsafe {
            CertAddCertificateContextToStore(Some(only.0), found, CERT_STORE_ADD_ALWAYS, None)
        }
        .expect("se copia la raíz");
        // SAFETY: Windows dio este contexto para nosotros; se libera una vez.
        let _ = unsafe { CertFreeCertificateContext(Some(found)) };
        only
    }

    /// Un almacén vacío, en memoria: un equipo que no confía en ninguna raíz.
    #[cfg(test)]
    fn empty() -> Self {
        // SAFETY: almacén en memoria, sin parámetros; pasa enseguida a `Roots`, que lo cierra.
        unsafe {
            CertOpenStore(
                windows::Win32::Security::Cryptography::CERT_STORE_PROV_MEMORY,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(0),
                None,
            )
        }
        .map(Self)
        .expect("se abre un almacén en memoria")
    }
}

impl Drop for Roots {
    fn drop(&mut self) {
        // SAFETY: el almacén lo dio CertOpenStore y solo se cierra aquí, una vez.
        let _ = unsafe { CertCloseStore(Some(self.0), 0) };
    }
}

/// Un contexto de administración de catálogos; se libera al soltarlo.
struct CatAdmin(isize);

impl Drop for CatAdmin {
    fn drop(&mut self) {
        // SAFETY: el contexto lo dio CryptCATAdminAcquireContext2 y solo se libera aquí.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

/// Un catálogo encontrado por su resumen; se libera al soltarlo, antes que su contexto.
struct CatInfo<'a> {
    admin: &'a CatAdmin,
    info: isize,
}

impl Drop for CatInfo<'_> {
    fn drop(&mut self) {
        // SAFETY: `info` lo dio CryptCATAdminEnumCatalogFromHash con este contexto, que sigue
        // vivo (se toma prestado), y solo se libera aquí.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.info, 0) };
    }
}

/// El resumen en hexadecimal y mayúsculas, como lo guardan los catálogos (su "etiqueta").
fn member_tag(hash: &[u8]) -> String {
    let mut tag = String::with_capacity(hash.len() * 2);
    for byte in hash {
        let _ = write!(tag, "{byte:02X}");
    }
    tag
}

/// No se pudo mirar en los catálogos. Sin el motivo, que no se enseña: del archivo solo se dice que
/// no tiene firma incrustada.
#[derive(Debug)]
struct CatalogUnread;

/// La firma de catálogo: `Ok(None)` si el archivo no está en ningún catálogo del sistema.
/// `name` solo lo nombra: se lee de `file`.
fn catalog(
    name: PCWSTR,
    file: &OwnedHandle,
    roots: &Roots,
) -> Result<Option<Outcome>, CatalogUnread> {
    // SHA-256 primero; si no está, SHA-1 (`PCWSTR::null()`), que usan los catálogos antiguos.
    for algorithm in [BCRYPT_SHA256_ALGORITHM, PCWSTR::null()] {
        let mut handle = 0isize;
        // SAFETY: `handle` es nuestro; el GUID y el nombre del algoritmo son constantes que
        // viven siempre. El contexto pasa enseguida a `CatAdmin`, que lo libera.
        unsafe {
            CryptCATAdminAcquireContext2(
                &mut handle,
                Some(&DRIVER_ACTION_VERIFY),
                algorithm,
                None,
                None,
            )
        }
        .map_err(|_| CatalogUnread)?;
        let admin = CatAdmin(handle);

        // El resumen se calcula desde el principio del archivo.
        rewind(file).map_err(|_| CatalogUnread)?;
        let mut hash = [0u8; MAX_HASH];
        let mut hash_len = MAX_HASH as u32;
        // SAFETY: el contexto y el handle son válidos; `hash` es nuestro y mide `hash_len`
        // bytes, que es lo que Windows puede escribir.
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin.0,
                file.raw(),
                &mut hash_len,
                Some(hash.as_mut_ptr()),
                None,
            )
        }
        .map_err(|_| CatalogUnread)?;
        let hash = hash
            .get_mut(..usize::try_from(hash_len).unwrap_or(usize::MAX))
            .ok_or(CatalogUnread)?;

        // SAFETY: el contexto es válido y `hash` es nuestro; sin catálogo anterior.
        let info = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, hash, None, None) };
        if info == 0 {
            continue;
        }
        let info = CatInfo {
            admin: &admin,
            info,
        };
        let mut catalog_info = CATALOG_INFO {
            cbStruct: struct_size::<CATALOG_INFO>(),
            ..CATALOG_INFO::default()
        };
        // SAFETY: `info.info` es un catálogo vivo y `catalog_info` es nuestra, con su tamaño.
        unsafe { CryptCATCatalogInfoFromContext(info.info, &mut catalog_info, 0) }
            .map_err(|_| CatalogUnread)?;
        // La ruta del catálogo tiene que terminar en cero dentro del array.
        if !catalog_info.wszCatalogFile.contains(&0) {
            return Err(CatalogUnread);
        }
        let tag = crate::wide(&member_tag(hash)).ok_or(CatalogUnread)?;
        let mut member = WINTRUST_CATALOG_INFO {
            cbStruct: struct_size::<WINTRUST_CATALOG_INFO>(),
            dwCatalogVersion: 0,
            pcwszCatalogFilePath: PCWSTR(catalog_info.wszCatalogFile.as_ptr()),
            pcwszMemberTag: PCWSTR(tag.as_ptr()),
            pcwszMemberFilePath: name,
            hMemberFile: file.raw(),
            pbCalculatedFileHash: hash.as_mut_ptr(),
            cbCalculatedFileHash: hash_len,
            pcCatalogContext: std::ptr::null_mut(),
            hCatAdmin: admin.0,
        };
        let outcome = verify(
            WTD_CHOICE_CATALOG,
            WINTRUST_DATA_0 {
                pCatalog: &mut member,
            },
            roots,
        );
        drop(info);
        return Ok(Some(outcome));
    }
    Ok(None)
}

/// Una firma comprobada y, si es válida, quién la firmó.
#[derive(Debug)]
pub(crate) struct Verified {
    pub(crate) signature: Signature,
    /// Solo con firma válida (y si se pudo leer su cadena).
    pub(crate) signer: Option<SignerId>,
}

impl Verified {
    fn only(signature: Signature) -> Self {
        Self {
            signature,
            signer: None,
        }
    }
}

/// La firma de un archivo ya abierto (para leer) sin seguir enlaces: incrustada y, si no
/// tiene, de catálogo, y quién la firmó. `name` es su ruta, solo para nombrarlo: no se vuelve a
/// abrir.
pub(crate) fn verify_file(name: PCWSTR, file: &OwnedHandle) -> Verified {
    match Roots::machine() {
        Ok(roots) => verify_with(name, file, &roots),
        Err(reason) => Verified::only(Signature::Unknown { reason }),
    }
}

/// Solo la firma de [`verify_file`].
#[cfg(test)]
pub(crate) fn signature(name: PCWSTR, file: &OwnedHandle) -> Signature {
    verify_file(name, file).signature
}

/// Solo la firma de [`verify_with`].
#[cfg(test)]
fn signature_with(name: PCWSTR, file: &OwnedHandle, roots: &Roots) -> Signature {
    verify_with(name, file, roots).signature
}

/// Como [`verify_file`], con `roots` como las raíces en las que confía el equipo.
fn verify_with(name: PCWSTR, file: &OwnedHandle, roots: &Roots) -> Verified {
    let mut size = 0i64;
    // SAFETY: el handle es válido mientras viva `file`; `size` es nuestro.
    if let Err(e) = unsafe { GetFileSizeEx(file.raw(), &mut size) } {
        return Verified::only(Signature::Unknown {
            reason: SignatureReason::Windows(hresult_error(e.code())),
        });
    }
    if size > MAX_SIGNED_FILE {
        return Verified::only(Signature::Unknown {
            reason: SignatureReason::TooLarge {
                max_mib: MAX_SIGNED_FILE.unsigned_abs() >> 20,
            },
        });
    }
    // Solo un ejecutable: Windows elige el SIP por el contenido, y el de PE es el que lee la
    // firma del handle. Otros la leen abriendo el archivo por su nombre (F-0b89bb2e65), y eso
    // vale también para la rama de catálogo (X-ebf7ebaeff).
    if !pe::is_image(file) {
        return Verified::only(Signature::Unknown {
            reason: SignatureReason::NotExecutable,
        });
    }
    match embedded(name, file, roots) {
        Outcome::Signed { signer, result } => signed(signer, SignatureSource::Embedded, result),
        Outcome::Error(reason) => Verified::only(Signature::Unknown { reason }),
        Outcome::NoSignature => match catalog(name, file, roots) {
            Ok(Some(Outcome::Signed { signer, result })) => {
                signed(signer, SignatureSource::Catalog, result)
            }
            Ok(Some(Outcome::NoSignature)) | Ok(None) => Verified::only(Signature::Unsigned {
                catalog_checked: true,
            }),
            // No se pudo mirar en los catálogos: solo se sabe que no tiene firma incrustada.
            Ok(Some(Outcome::Error(_))) | Err(_) => Verified::only(Signature::Unsigned {
                catalog_checked: false,
            }),
        },
    }
}

fn signed(
    signer: Option<String>,
    source: SignatureSource,
    result: Result<Option<SignerId>, SignatureReason>,
) -> Verified {
    match result {
        Ok(id) => Verified {
            signature: Signature::Valid { signer, source },
            signer: id,
        },
        Err(reason) => Verified::only(Signature::Invalid {
            signer,
            source,
            reason,
        }),
    }
}

/// Lo más largo que se copia de un certificado para [`SignerId`] (un nombre, una clave).
const MAX_PART: usize = 64 << 10;

/// Quién firma, para saber si dos archivos son del mismo firmante (`identity.rs`, el `.mui` de
/// un programa): el nombre completo (DN, tal como va codificado) del certificado que firma y la
/// clave pública de la raíz de su cadena.
///
/// - No basta el nombre simple: cualquiera con un certificado de firma de una CA de confianza
///   puede tener el mismo (hallazgo F-f76bfb6207). El DN lleva además la organización, el lugar
///   y el país, que la CA comprueba.
/// - Tampoco sirven la huella ni la clave del certificado, ni la CA que lo emite: Microsoft firma
///   cada programa y su `.mui` con certificados y claves distintos, a veces de CA intermedias
///   distintas (PCA 2011 y PCA 2026). Siempre con el mismo DN y la misma raíz: comprobado con los
///   363 programas de System32 que tienen `.mui` en este equipo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignerId {
    subject: Vec<u8>,
    root_key: PublicKey,
}

/// Una clave pública (`CERT_PUBLIC_KEY_INFO`): su algoritmo, sus parámetros y sus bits.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicKey {
    algorithm: Vec<u8>,
    parameters: Vec<u8>,
    key: Vec<u8>,
    unused_bits: u32,
}

impl SignerId {
    /// El firmante de la primera cadena (la del certificado que firma); `None` si algo no se
    /// puede leer o es demasiado largo.
    fn of(chains: &[Vec<&CERT_CONTEXT>]) -> Option<Self> {
        let chain = chains.first()?;
        let leaf = cert_info(chain.first()?)?;
        let root = cert_info(chain.last()?)?;
        let key = &root.SubjectPublicKeyInfo;
        let algorithm = if key.Algorithm.pszObjId.is_null() {
            Vec::new()
        } else {
            // SAFETY: el identificador del algoritmo es una cadena terminada en cero del
            // certificado, que vive lo que el estado de la verificación.
            let oid = unsafe { key.Algorithm.pszObjId.as_bytes() };
            (oid.len() <= MAX_PART).then(|| oid.to_vec())?
        };
        Some(Self {
            subject: blob(leaf.Subject.pbData, leaf.Subject.cbData)?,
            root_key: PublicKey {
                algorithm,
                parameters: blob(
                    key.Algorithm.Parameters.pbData,
                    key.Algorithm.Parameters.cbData,
                )?,
                key: blob(key.PublicKey.pbData, key.PublicKey.cbData)?,
                unused_bits: key.PublicKey.cUnusedBits,
            },
        })
    }
}

/// Los datos decodificados de un certificado.
fn cert_info(cert: &CERT_CONTEXT) -> Option<&CERT_INFO> {
    if cert.pCertInfo.is_null() {
        return None;
    }
    // SAFETY: `pCertInfo` no es nulo y es parte del certificado, que está prestado.
    Some(unsafe { &*cert.pCertInfo })
}

/// Una copia de los `len` bytes de un blob de un certificado; `None` si pasa de [`MAX_PART`] o
/// si dice tener datos y el puntero es nulo.
fn blob(data: *const u8, len: u32) -> Option<Vec<u8>> {
    let len = usize::try_from(len).ok()?;
    if len == 0 {
        return Some(Vec::new());
    }
    if data.is_null() || len > MAX_PART {
        return None;
    }
    // SAFETY: Windows deja `len` bytes en `data`, que es parte de un certificado vivo (el que
    // presta quien llama).
    Some(unsafe { std::slice::from_raw_parts(data, len) }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::{LocalPath, Want};
    use rewall_model::ProbeSubject;
    use windows::Win32::Foundation::{CERT_E_UNTRUSTEDROOT, E_ACCESSDENIED, TRUST_E_BAD_DIGEST};
    use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

    #[test]
    fn los_codigos_de_win_verify_trust() {
        assert_eq!(classify(HRESULT(0)), Ok(()));
        for none in [
            TRUST_E_NOSIGNATURE,
            TRUST_E_SUBJECT_FORM_UNKNOWN,
            TRUST_E_PROVIDER_UNKNOWN,
        ] {
            assert_eq!(classify(none), Err(Classified::NoSignature));
        }
        // Archivo modificado o certificado en el que Windows no confía: firmado, pero no válido.
        assert_eq!(classify(TRUST_E_BAD_DIGEST), Err(Classified::Invalid));
        assert_eq!(classify(CERT_E_UNTRUSTEDROOT), Err(Classified::Invalid));
        // Acceso denegado no dice nada de la firma.
        assert_eq!(classify(E_ACCESSDENIED), Err(Classified::Error));
    }

    #[test]
    fn la_etiqueta_es_el_resumen_en_hexadecimal() {
        assert_eq!(member_tag(&[0x00, 0xAB, 0x0F]), "00AB0F");
        assert_eq!(member_tag(&[]), "");
    }

    #[test]
    fn el_mensaje_de_un_hresult_lleva_su_numero() {
        let text = hresult_error(TRUST_E_NOSIGNATURE).to_string();
        assert!(text.ends_with("(0x800B0100)"), "{text}");
    }

    /// Abre un archivo de Windows sin seguir enlaces, como lo hace `program_identity`.
    fn open_windows_file(relative: &str) -> crate::files::OpenedPath {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let path = std::path::PathBuf::from(windows).join(relative);
        let local = LocalPath::new(&path, &ProbeSubject::AnyExists).expect("ruta local");
        local
            .open_no_follow(FILE_GENERIC_READ, Want::File)
            .expect("se abre sin seguir enlaces")
    }

    /// Una ruta que no existe, terminada en cero: si WinVerifyTrust la abriera, fallaría.
    fn missing_name() -> Vec<u16> {
        crate::wide(r"C:\ReWALL-no-existe\no-existe.exe").unwrap()
    }

    #[test]
    fn la_firma_de_catalogo_se_lee_del_handle_y_no_de_la_ruta() {
        let file = open_windows_file(r"System32\cmd.exe");
        let name = missing_name();
        match signature(PCWSTR(name.as_ptr()), file.file()) {
            Signature::Valid {
                signer: Some(signer),
                source: SignatureSource::Catalog,
            } => assert!(signer.contains("Microsoft"), "{signer}"),
            other => panic!("cmd.exe tiene firma de catálogo de Microsoft: {other:?}"),
        }
    }

    #[test]
    fn la_firma_incrustada_se_lee_del_handle_y_no_de_la_ruta() {
        let file = open_windows_file(r"System32\curl.exe");
        let name = missing_name();
        match signature(PCWSTR(name.as_ptr()), file.file()) {
            Signature::Valid {
                signer: Some(signer),
                source: SignatureSource::Embedded,
            } => assert!(signer.contains("Microsoft"), "{signer}"),
            other => panic!("curl.exe lleva firma de Microsoft dentro: {other:?}"),
        }
    }

    // --- La ruta real a WinVerifyTrust (hallazgos F-0b89bb2e65 y X-ebf7ebaeff) -------------
    //
    // Windows elige el SIP por el contenido del handle. El de PE lee la firma del handle, pero
    // otros no: el de MSI la lee abriendo el archivo por su nombre (comprobado en Windows 11, ver
    // SKILLS.md). Si el nombre es un enlace que otro cambió por `\\atacante\recurso`, ReWALL le
    // entregaría su autenticación NTLM. Por eso solo se verifica la firma de un ejecutable (PE).

    /// Una copia de un archivo en `%TEMP%`, con el nombre que se pida. Se borra al soltarla.
    struct TempCopy {
        dir: std::path::PathBuf,
        path: std::path::PathBuf,
    }

    impl TempCopy {
        fn new(tag: &str, from: &std::path::Path, name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("ReWALL-firma-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("se crea la carpeta temporal");
            let path = dir.join(name);
            std::fs::copy(from, &path)
                .unwrap_or_else(|e| panic!("se copia {}: {e}", from.display()));
            Self { dir, path }
        }

        fn open(&self) -> crate::files::OpenedPath {
            LocalPath::new(&self.path, &ProbeSubject::AnyExists)
                .expect("ruta local")
                .open_no_follow(FILE_GENERIC_READ, Want::File)
                .expect("se abre sin seguir enlaces")
        }

        /// Su ruta, terminada en cero.
        fn name(&self) -> Vec<u16> {
            crate::wide(&self.path.to_string_lossy()).expect("ruta sin ceros")
        }
    }

    impl Drop for TempCopy {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn windows_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(
            std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()),
        )
    }

    /// Un catálogo de Windows: un archivo firmado (PKCS #7) que no es un ejecutable.
    fn windows_catalog() -> std::path::PathBuf {
        let folder = windows_dir().join(r"System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}");
        std::fs::read_dir(&folder)
            .expect("existe la carpeta de catálogos")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .find(|path| {
                path.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("cat"))
            })
            .expect("hay algún catálogo")
    }

    /// "No se sabe" porque no es un ejecutable.
    fn assert_not_an_image(what: &str, signature: &Signature) {
        match signature {
            Signature::Unknown { reason } => {
                assert!(
                    reason.to_string().contains("ejecutable"),
                    "{what}: {reason}"
                );
            }
            other => panic!("{what} no es un ejecutable: no se verifica su firma: {other:?}"),
        }
    }

    #[test]
    fn un_archivo_firmado_que_no_es_un_ejecutable_no_se_verifica() {
        // Un catálogo con nombre de programa: firmado por Microsoft, pero no es un PE.
        let copy = TempCopy::new("no-pe", &windows_catalog(), "Programa.exe");
        let opened = copy.open();
        let name = copy.name();
        let signature = signature(PCWSTR(name.as_ptr()), opened.file());
        assert_not_an_image("un catálogo", &signature);
    }

    #[test]
    fn un_miembro_de_catalogo_que_no_es_un_ejecutable_no_se_busca_en_los_catalogos() {
        // system.ini está en un catálogo de Windows, pero no es un PE. Con una ruta que no existe:
        // el resultado no puede depender de ella.
        let copy = TempCopy::new("no-pe-catalogo", &windows_dir().join("system.ini"), "x.exe");
        let opened = copy.open();
        let name = missing_name();
        let signature = signature(PCWSTR(name.as_ptr()), opened.file());
        assert_not_an_image("system.ini", &signature);
    }

    /// Verifica `program` (un PE de Windows) pasando como nombre un archivo con un oplock puesto:
    /// si Windows lo abriera para leerlo, el oplock se rompería.
    fn assert_name_not_opened(program: &'static str, source: SignatureSource) {
        // Una carpeta por test: corren a la vez.
        let tag = format!("oplock-{}", program.replace('\\', "-"));
        let decoy = TempCopy::new(&tag, &windows_dir().join("system.ini"), "x.exe");
        let oplock = crate::test_support::Oplock::read_write_handle(&decoy.path)
            .expect("se concede el oplock");
        let name = decoy.name();
        // En otro hilo: si abriera el nombre, se quedaría esperando a que se confirme la ruptura.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let file = open_windows_file(program);
            let _ = sender.send(signature(PCWSTR(name.as_ptr()), file.file()));
        });
        let result = receiver.recv_timeout(crate::test_support::QUERY_LIMIT);
        let broken = oplock.broken();
        drop(oplock);
        let signature = result.expect("la verificación no termina: se quedó abriendo el nombre");
        assert!(
            !broken,
            "{program}: WinVerifyTrust abrió el nombre que se le pasó"
        );
        match signature {
            Signature::Valid { source: got, .. } => assert_eq!(got, source, "{program}"),
            other => panic!("{program} tiene firma válida: {other:?}"),
        }
    }

    // --- Quién firma (hallazgo F-f76bfb6207) ------------------------------------------------

    fn signer_of(relative: &str) -> SignerId {
        let file = open_windows_file(relative);
        let name = missing_name();
        let verified = verify_file(PCWSTR(name.as_ptr()), file.file());
        assert!(
            matches!(verified.signature, Signature::Valid { .. }),
            "{relative}: {verified:?}"
        );
        verified
            .signer
            .expect("con firma válida se sabe quién firma")
    }

    #[test]
    fn dos_programas_de_windows_de_catalogos_distintos_tienen_el_mismo_firmante() {
        // Los dos con firma de catálogo de "Microsoft Windows", cada uno de su catálogo. Con
        // certificados, claves y CA intermedias distintas lo prueba `tests/admin/firma.rs`.
        assert_eq!(
            signer_of(r"System32\cmd.exe"),
            signer_of(r"System32\where.exe")
        );
    }

    #[test]
    fn otro_nombre_completo_es_otro_firmante() {
        // "Microsoft 3rd Party Application Component" y "Microsoft Windows": la misma raíz.
        assert_ne!(
            signer_of(r"System32\curl.exe"),
            signer_of(r"System32\cmd.exe")
        );
    }

    #[test]
    fn una_firma_que_no_es_valida_no_dice_quien_firma() {
        let file = open_windows_file(r"System32\curl.exe");
        let name = missing_name();
        let verified = verify_with(PCWSTR(name.as_ptr()), file.file(), &Roots::empty());
        assert!(matches!(verified.signature, Signature::Invalid { .. }));
        assert_eq!(verified.signer, None);
    }

    // --- Raíces del almacén del usuario (hallazgo F-49de038701) -----------------------------
    //
    // WinVerifyTrust acepta cadenas que acaban en una raíz de `CurrentUser\Root`, y ese almacén
    // lo cambia cualquier programa de la cuenta (tras un aviso que él mismo puede pulsar). Una
    // firma solo es válida si su raíz está en el almacén de la máquina. Aquí, la máquina es un
    // almacén vacío: las firmas de Microsoft, que Windows acepta, acaban en una raíz que no está.

    /// Firmado, pero no válido, porque la raíz no es de las del equipo.
    fn assert_root_not_trusted(what: &str, signature: &Signature, expected: SignatureSource) {
        match signature {
            Signature::Invalid {
                signer: Some(signer),
                source,
                reason,
            } => {
                assert!(signer.contains("Microsoft"), "{what}: {signer}");
                assert_eq!(*source, expected, "{what}");
                assert!(reason.to_string().contains("raíz"), "{what}: {reason}");
            }
            other => panic!("{what}: su raíz no está en el almacén del equipo: {other:?}"),
        }
    }

    #[test]
    fn una_firma_incrustada_cuya_raiz_no_es_del_equipo_no_es_valida() {
        let file = open_windows_file(r"System32\curl.exe");
        let name = missing_name();
        let signature = signature_with(PCWSTR(name.as_ptr()), file.file(), &Roots::empty());
        assert_root_not_trusted("curl.exe", &signature, SignatureSource::Embedded);
    }

    #[test]
    fn una_firma_de_catalogo_cuya_raiz_no_es_del_equipo_no_es_valida() {
        let file = open_windows_file(r"System32\cmd.exe");
        let name = missing_name();
        let signature = signature_with(PCWSTR(name.as_ptr()), file.file(), &Roots::empty());
        assert_root_not_trusted("cmd.exe", &signature, SignatureSource::Catalog);
    }

    /// Hallazgo `F-49de038701`: la fecha con la que se da por buena una firma sale de su sello de
    /// tiempo (la contrafirma), así que la raíz de este también tiene que ser del equipo. La firma
    /// de `curl.exe` acaba en la raíz de Microsoft de 2011, y su sello en la de 2010.
    #[test]
    fn un_sello_de_tiempo_cuya_raiz_no_es_del_equipo_no_vale() {
        let file = open_windows_file(r"System32\curl.exe");
        let name = missing_name();
        let roots = Roots::only(w!("Microsoft Root Certificate Authority 2011"));
        let signature = signature_with(PCWSTR(name.as_ptr()), file.file(), &roots);
        assert_root_not_trusted("curl.exe", &signature, SignatureSource::Embedded);
    }

    /// El almacén se abre antes de verificar, y Windows puede instalar la raíz durante la
    /// verificación (las de `AuthRoot` llegan la primera vez que hacen falta): se tiene que ver.
    /// Aquí, un almacén de prueba del usuario al que se añade un certificado ya abierto.
    #[test]
    fn una_raiz_instalada_despues_de_abrir_el_almacen_se_ve() {
        use windows::Win32::Security::Cryptography::{
            CERT_STORE_ADD_ALWAYS, CERT_STORE_DELETE_FLAG, CERT_SYSTEM_STORE_CURRENT_USER,
            CertAddCertificateContextToStore, CertEnumCertificatesInStore,
            CertUnregisterSystemStore,
        };

        /// Borra el almacén de prueba al soltarlo.
        struct TestStore(Vec<u16>);
        impl Drop for TestStore {
            fn drop(&mut self) {
                let flags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG.0;
                // SAFETY: el nombre termina en cero.
                let _ = unsafe { CertUnregisterSystemStore(self.0.as_ptr().cast(), flags) };
            }
        }

        let name = crate::wide(&format!("ReWALL-test-raices-{}", std::process::id())).unwrap();
        let store = TestStore(name);
        // SAFETY: almacén de sistema del usuario con un nombre terminado en cero; se crea si no
        // está y pasa enseguida a `Roots`, que lo cierra.
        let writer = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                CERT_QUERY_ENCODING_TYPE(0),
                None,
                CERT_OPEN_STORE_FLAGS(CERT_SYSTEM_STORE_CURRENT_USER),
                Some(store.0.as_ptr().cast()),
            )
        }
        .map(Roots)
        .expect("se crea el almacén de prueba");
        let roots = Roots::system(CERT_SYSTEM_STORE_CURRENT_USER, PCWSTR(store.0.as_ptr()))
            .expect("se abre para leer");

        let machine = Roots::machine().expect("el almacén del equipo");
        // SAFETY: el almacén está abierto; el certificado lo libera la siguiente enumeración o
        // `CertFreeCertificateContext`.
        let cert = unsafe { CertEnumCertificatesInStore(machine.0, None) };
        assert!(!cert.is_null(), "el equipo tiene alguna raíz");
        // SAFETY: el almacén de escritura y el certificado son válidos.
        unsafe {
            CertAddCertificateContextToStore(Some(writer.0), cert, CERT_STORE_ADD_ALWAYS, None)
        }
        .expect("se añade el certificado");
        // SAFETY: no nulo y vivo hasta que se libera, abajo.
        let found = roots.contains_root_of(&[unsafe { &*cert }]);
        // SAFETY: Windows dio este contexto para nosotros; se libera una vez.
        let _ = unsafe { CertFreeCertificateContext(Some(cert)) };
        assert!(found, "no ve lo que se instaló después de abrirlo");
    }

    #[test]
    fn la_firma_incrustada_no_abre_el_nombre() {
        assert_name_not_opened(r"System32\curl.exe", SignatureSource::Embedded);
    }

    #[test]
    fn la_firma_de_catalogo_no_abre_el_nombre() {
        assert_name_not_opened(r"System32\cmd.exe", SignatureSource::Catalog);
    }
}
