//! Estado de WFP en vivo (`fwpuclnt.dll`): proveedores, subcapas, capas y filtros con todas sus
//! condiciones, convertidos al modelo. Es el mismo [`WfpSnapshot`] que saca `rewall-netsh` de
//! una copia de `netsh wfp show state`, pero leído de la API en el momento.
//!
//! - **Solo lectura**: la sesión con el motor es normal (no dinámica) y no añade, cambia ni
//!   borra nada.
//! - Leer exige administrador (o ser uno de los servicios con permiso): sin él, abrir el motor
//!   funciona, pero enumerar devuelve acceso denegado ([`WfpError::is_access_denied`]).
//! - Los handles y la memoria de WFP se liberan con `Drop`: el motor (`FwpmEngineClose0`), los
//!   handles de enumeración (`Fwpm…DestroyEnumHandle0`), la transacción de lectura
//!   (`FwpmTransactionAbort0`) y todo lo que reserva WFP (`FwpmFreeMemory0`).
//! - [`Engine::snapshot`] lo lee todo dentro de una transacción de solo lectura: la foto es
//!   coherente aunque otro programa cambie WFP mientras tanto.
//! - Ningún puntero de WFP sale de este módulo: hacia fuera solo hay tipos de `rewall-model`.

mod convert;
mod token;

#[cfg(test)]
mod tests;

use std::ffi::c_void;
use std::fmt;
use std::ptr::null_mut;

use rewall_model::{Filter, LayerInfo, Provider, SnapshotParts, SubLayer, WfpSnapshot};
use windows::Win32::Foundation::{
    E_ACCESSDENIED, ERROR_ACCESS_DENIED, FWP_E_FILTER_NOT_FOUND, HANDLE, WIN32_ERROR,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER0, FWPM_LAYER0, FWPM_PROVIDER0, FWPM_SUBLAYER0, FWPM_TXN_READ_ONLY,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFilterGetById0, FwpmFreeMemory0, FwpmLayerCreateEnumHandle0,
    FwpmLayerDestroyEnumHandle0, FwpmLayerEnum0, FwpmProviderCreateEnumHandle0,
    FwpmProviderDestroyEnumHandle0, FwpmProviderEnum0, FwpmSubLayerCreateEnumHandle0,
    FwpmSubLayerDestroyEnumHandle0, FwpmSubLayerEnum0, FwpmTransactionAbort0,
    FwpmTransactionBegin0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{HRESULT, PCWSTR};

pub use token::is_elevated;

/// Error de una llamada a WFP: qué función falló y con qué código.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpError {
    /// La función de la API (`FwpmFilterEnum0`…).
    pub call: &'static str,
    /// Lo que devolvió: un error de Win32 (`5`, acceso denegado) o un `HRESULT`
    /// (`0x80320003`, `FWP_E_FILTER_NOT_FOUND`).
    pub code: u32,
}

impl WfpError {
    /// `true` si falló por falta de permisos (hace falta ser administrador).
    pub fn is_access_denied(&self) -> bool {
        self.code == ERROR_ACCESS_DENIED.0 || self.code == E_ACCESSDENIED.0 as u32
    }
}

impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} devolvió 0x{:08X}", self.call, self.code)?;
        if self.is_access_denied() {
            return f.write_str(" (acceso denegado: leer WFP exige ser administrador)");
        }
        // Los errores de Win32 son números pequeños; los demás ya son un HRESULT.
        let hresult = match u16::try_from(self.code) {
            Ok(_) => WIN32_ERROR(self.code).to_hresult(),
            Err(_) => HRESULT(self.code as i32),
        };
        let message = hresult.message();
        let message = message.trim();
        if message.is_empty() {
            Ok(())
        } else {
            write!(f, " ({message})")
        }
    }
}

impl std::error::Error for WfpError {}

fn check(call: &'static str, code: u32) -> Result<(), WfpError> {
    if code == 0 {
        Ok(())
    } else {
        Err(WfpError { call, code })
    }
}

/// Memoria que reservó WFP; se libera con `FwpmFreeMemory0` al soltarla.
struct FwpMemory(*mut c_void);

impl Drop for FwpMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: el puntero lo reservó WFP (una llamada `Fwpm…Enum0` o `…GetById0`) y este
            // guardián es su único dueño: se libera una sola vez. `FwpmFreeMemory0` lo deja nulo.
            unsafe { FwpmFreeMemory0(&mut self.0) };
        }
    }
}

/// Las funciones de un tipo de enumeración de WFP (`Fwpm…CreateEnumHandle0`, `Fwpm…Enum0` y
/// `Fwpm…DestroyEnumHandle0`).
struct EnumApi<T> {
    create_call: &'static str,
    next_call: &'static str,
    /// Crea el handle sin plantilla (todos los objetos).
    create: unsafe fn(HANDLE, *mut HANDLE) -> u32,
    next: unsafe fn(HANDLE, HANDLE, u32, *mut *mut *mut T, *mut u32) -> u32,
    destroy: unsafe fn(HANDLE, HANDLE) -> u32,
}

// SAFETY (las cuatro clausuras `create` de abajo): `Engine::enumerate`, el único que las llama,
// pasa el handle de un motor abierto y una salida válida; la plantilla nula pide todos los
// objetos.
const PROVIDERS: EnumApi<FWPM_PROVIDER0> = EnumApi {
    create_call: "FwpmProviderCreateEnumHandle0",
    next_call: "FwpmProviderEnum0",
    create: |engine, handle| unsafe { FwpmProviderCreateEnumHandle0(engine, None, handle) },
    next: FwpmProviderEnum0,
    destroy: FwpmProviderDestroyEnumHandle0,
};

const SUBLAYERS: EnumApi<FWPM_SUBLAYER0> = EnumApi {
    create_call: "FwpmSubLayerCreateEnumHandle0",
    next_call: "FwpmSubLayerEnum0",
    create: |engine, handle| unsafe { FwpmSubLayerCreateEnumHandle0(engine, None, handle) },
    next: FwpmSubLayerEnum0,
    destroy: FwpmSubLayerDestroyEnumHandle0,
};

const LAYERS: EnumApi<FWPM_LAYER0> = EnumApi {
    create_call: "FwpmLayerCreateEnumHandle0",
    next_call: "FwpmLayerEnum0",
    create: |engine, handle| unsafe { FwpmLayerCreateEnumHandle0(engine, None, handle) },
    next: FwpmLayerEnum0,
    destroy: FwpmLayerDestroyEnumHandle0,
};

const FILTERS: EnumApi<FWPM_FILTER0> = EnumApi {
    create_call: "FwpmFilterCreateEnumHandle0",
    next_call: "FwpmFilterEnum0",
    create: |engine, handle| unsafe { FwpmFilterCreateEnumHandle0(engine, None, handle) },
    next: FwpmFilterEnum0,
    destroy: FwpmFilterDestroyEnumHandle0,
};

/// Un handle de enumeración abierto; se destruye al soltarlo.
struct EnumHandle<'e> {
    engine: &'e Engine,
    handle: HANDLE,
    destroy: unsafe fn(HANDLE, HANDLE) -> u32,
}

impl Drop for EnumHandle<'_> {
    fn drop(&mut self) {
        // SAFETY: el handle lo creó la función `create` de la misma `EnumApi` con este motor,
        // que sigue abierto (lo presta `'e`), y solo se destruye aquí.
        unsafe { (self.destroy)(self.engine.handle, self.handle) };
    }
}

/// Una transacción de solo lectura abierta; se cierra al soltarla.
struct ReadTransaction<'e> {
    engine: &'e Engine,
}

impl Drop for ReadTransaction<'_> {
    fn drop(&mut self) {
        // SAFETY: la transacción la abrió `begin_read` en este motor, que sigue abierto. Es de
        // solo lectura: abortarla no deshace nada, solo la cierra.
        unsafe { FwpmTransactionAbort0(self.engine.handle) };
    }
}

/// Sesión con el motor de filtrado (BFE), solo para leer. No es dinámica: cerrarla no borra
/// nada, porque nunca crea nada.
pub struct Engine {
    handle: HANDLE,
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: el handle lo abrió `FwpmEngineOpen0` y solo se cierra aquí, una vez. Los
        // guardianes que lo usan (enumeraciones, transacción) lo toman prestado, así que ya se
        // han soltado.
        unsafe { FwpmEngineClose0(self.handle) };
    }
}

impl fmt::Debug for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Engine")
    }
}

/// Entradas que se piden en cada vuelta de una enumeración.
const PAGE: u32 = 256;

impl Engine {
    /// Abre una sesión normal (no dinámica) con el motor local. Funciona sin administrador;
    /// lo que lo exige es leer.
    pub fn open() -> Result<Self, WfpError> {
        let mut handle = HANDLE::default();
        // SAFETY: `serverName` tiene que ser nulo (motor local); sin credenciales ni sesión
        // (las del hilo y una sesión normal). `handle` es una salida válida.
        let code =
            unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, None, &mut handle) };
        check("FwpmEngineOpen0", code)?;
        Ok(Self { handle })
    }

    /// Recorre una enumeración por páginas y convierte cada entrada al modelo.
    fn enumerate<T, R>(
        &self,
        api: &EnumApi<T>,
        convert: unsafe fn(&T) -> R,
    ) -> Result<Vec<R>, WfpError> {
        let mut handle = HANDLE::default();
        // SAFETY: motor abierto y una salida válida (contrato de `EnumApi::create`).
        check(api.create_call, unsafe {
            (api.create)(self.handle, &mut handle)
        })?;
        let _handle = EnumHandle {
            engine: self,
            handle,
            destroy: api.destroy,
        };
        let mut out = Vec::new();
        loop {
            let mut entries: *mut *mut T = null_mut();
            let mut returned = 0u32;
            // SAFETY: motor y handle de enumeración abiertos; `entries` y `returned` son salidas
            // válidas. Lo que reserva WFP lo libera `_page`.
            check(api.next_call, unsafe {
                (api.next)(self.handle, handle, PAGE, &mut entries, &mut returned)
            })?;
            let _page = FwpMemory(entries.cast());
            if entries.is_null() || returned == 0 {
                break;
            }
            // SAFETY: WFP devuelve un array de `returned` punteros que vive hasta que se libere
            // `_page`, al final de la vuelta.
            let list = unsafe { std::slice::from_raw_parts(entries, returned as usize) };
            for &entry in list {
                // SAFETY: cada puntero es nulo o apunta a una entrada de WFP viva (está dentro
                // de `_page`), con sus propios punteros válidos o nulos: contrato de `convert`.
                if let Some(entry) = unsafe { entry.as_ref() } {
                    out.push(unsafe { convert(entry) });
                }
            }
            if returned < PAGE {
                break;
            }
        }
        Ok(out)
    }

    pub fn providers(&self) -> Result<Vec<Provider>, WfpError> {
        self.enumerate(&PROVIDERS, convert::provider)
    }

    pub fn sublayers(&self) -> Result<Vec<SubLayer>, WfpError> {
        self.enumerate(&SUBLAYERS, convert::sublayer)
    }

    /// Todas las capas, con su clave y su `layerId` numérico (el que trae un descarte).
    pub fn layers(&self) -> Result<Vec<LayerInfo>, WfpError> {
        self.enumerate(&LAYERS, convert::layer)
    }

    /// Todos los filtros de todas las capas (también las `*_DISCARD`), con sus condiciones.
    pub fn filters(&self) -> Result<Vec<Filter>, WfpError> {
        self.enumerate(&FILTERS, convert::filter)
    }

    /// El filtro con ese `filterId` (el que trae un descarte), en este momento. `Ok(None)` si
    /// no existe (`FWP_E_FILTER_NOT_FOUND`): por ejemplo, era de una sesión dinámica ya cerrada
    /// o BFE se reinició y los ids cambiaron.
    pub fn filter_by_id(&self, filter_id: u64) -> Result<Option<Filter>, WfpError> {
        let mut filter: *mut FWPM_FILTER0 = null_mut();
        // SAFETY: motor abierto y una salida válida; lo que reserva WFP lo libera `_memory`.
        let code = unsafe { FwpmFilterGetById0(self.handle, filter_id, &mut filter) };
        let _memory = FwpMemory(filter.cast());
        if code == FWP_E_FILTER_NOT_FOUND.0 as u32 {
            return Ok(None);
        }
        check("FwpmFilterGetById0", code)?;
        // SAFETY: WFP devolvió un filtro (o nulo) que vive hasta que se libere `_memory`, con
        // sus punteros válidos o nulos.
        Ok(unsafe { filter.as_ref() }.map(|f| unsafe { convert::filter(f) }))
    }

    /// Abre una transacción de solo lectura: mientras dure, lo que se lea es coherente.
    fn begin_read(&self) -> Result<ReadTransaction<'_>, WfpError> {
        // SAFETY: motor abierto; la transacción la cierra `ReadTransaction` al soltarla.
        check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(self.handle, FWPM_TXN_READ_ONLY)
        })?;
        Ok(ReadTransaction { engine: self })
    }

    /// Foto de todo el estado: proveedores, subcapas, capas y filtros, leídos en una misma
    /// transacción de solo lectura.
    pub fn snapshot(&self) -> Result<WfpSnapshot, WfpError> {
        let _transaction = self.begin_read()?;
        let parts = SnapshotParts {
            providers: self.providers()?,
            sublayers: self.sublayers()?,
            layers: self.layers()?,
            filters: self.filters()?,
        };
        Ok(WfpSnapshot::new(parts))
    }
}

/// Abre el motor y saca una foto del estado de WFP ([`Engine::snapshot`]). Exige administrador.
pub fn snapshot() -> Result<WfpSnapshot, WfpError> {
    Engine::open()?.snapshot()
}
