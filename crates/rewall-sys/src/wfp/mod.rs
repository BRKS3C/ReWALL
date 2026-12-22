//! WFP en vivo (`fwpuclnt.dll`): el estado (proveedores, subcapas, capas y filtros con todas sus
//! condiciones, convertidos al modelo) y los eventos de red. El estado es el mismo
//! [`WfpSnapshot`] que saca `rewall-netsh` de una copia de `netsh wfp show state`, pero leído de
//! la API en el momento.
//!
//! - **No añade, cambia ni borra ningún objeto**: la sesión con el motor es normal (no dinámica) y
//!   solo lee. Hay dos excepciones: [`Engine::set_event_collection`], que enciende o apaga la
//!   recogida de eventos (la usa el servicio), y [`test_support`] (feature `test-support`, solo para
//!   los tests de administrador), que crea objetos en una sesión dinámica.
//! - Leer exige administrador (o ser uno de los servicios con permiso): sin él, abrir el motor
//!   funciona, pero enumerar devuelve acceso denegado ([`WfpError::is_access_denied`]).
//! - Los handles y la memoria de WFP se liberan con `Drop`: el motor (`FwpmEngineClose0`), los
//!   handles de enumeración (`Fwpm…DestroyEnumHandle0`), la transacción de lectura
//!   (`FwpmTransactionAbort0`), la suscripción a eventos (`FwpmNetEventUnsubscribe0`) y todo lo
//!   que reserva WFP (`FwpmFreeMemory0`).
//! - [`Engine::snapshot`] lo lee todo dentro de una transacción de solo lectura: la foto es
//!   coherente aunque otro programa cambie WFP mientras tanto.
//! - Eventos de red: el estado de su recogida ([`Engine::event_collection_status`]), el
//!   registro ([`Engine::net_events`]) y la suscripción en tiempo real ([`subscribe`]).
//! - Lo que se copia tiene un tope, [`MAX_SNAPSHOT_BYTES`] por lectura y [`MAX_EVENT_BYTES`]
//!   por evento recibido: los datos los escriben otros productos y no pueden inflar sin límite
//!   la memoria del lector.
//! - Ningún puntero de WFP sale de este módulo: hacia fuera solo hay tipos de `rewall-model`.

mod convert;
mod events;

#[cfg(feature = "test-support")]
pub mod test_support;

#[cfg(test)]
mod tests;

use std::ffi::c_void;
use std::fmt;
use std::ptr::null_mut;

use convert::{Budget, OverBudget};
use rewall_model::{Filter, LayerInfo, Provider, SnapshotParts, SubLayer, WfpReason, WfpSnapshot};
use windows::Win32::Foundation::{
    E_ACCESSDENIED, ERROR_ACCESS_DENIED, FWP_E_FILTER_NOT_FOUND, FWP_E_NET_EVENTS_DISABLED, HANDLE,
    WIN32_ERROR,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_FILTER0, FWPM_LAYER0, FWPM_PROVIDER0, FWPM_SESSION0, FWPM_SUBLAYER0, FWPM_TXN_READ_ONLY,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterCreateEnumHandle0, FwpmFilterDestroyEnumHandle0,
    FwpmFilterEnum0, FwpmFilterGetById0, FwpmFreeMemory0, FwpmLayerCreateEnumHandle0,
    FwpmLayerDestroyEnumHandle0, FwpmLayerEnum0, FwpmProviderCreateEnumHandle0,
    FwpmProviderDestroyEnumHandle0, FwpmProviderEnum0, FwpmSubLayerCreateEnumHandle0,
    FwpmSubLayerDestroyEnumHandle0, FwpmSubLayerEnum0, FwpmTransactionAbort0,
    FwpmTransactionBegin0,
};
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{HRESULT, PCWSTR};

pub use crate::token::is_elevated;
pub use events::{
    DEFAULT_CHANNEL_CAPACITY, EventSource, MAX_EVENT_BYTES, NetEventSubscription, Next, subscribe,
};

/// Lo más que se copia de WFP en una lectura ([`Engine::snapshot`], una enumeración o
/// [`Engine::filter_by_id`]): 256 MiB, lo mismo que se deja leer de una copia de netsh
/// (`rewall_netsh::MAX_STATE_BYTES`). Se cobra lo que ocupa cada objeto en el modelo más sus
/// textos y blobs; el estado de este PC (622 filtros) se queda muy lejos.
pub const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;

/// Error al leer WFP. Al usuario se le enseña su motivo ([`Self::reason`]), que se redacta en su
/// idioma.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpError {
    /// Una llamada a la API falló.
    Api {
        /// La función de la API (`FwpmFilterEnum0`…).
        call: &'static str,
        /// Lo que devolvió: un error de Win32 (`5`, acceso denegado) o un `HRESULT`
        /// (`0x80320003`, `FWP_E_FILTER_NOT_FOUND`).
        code: u32,
    },
    /// Lo que hay en WFP pasa de `limit` bytes ([`MAX_SNAPSHOT_BYTES`]): no se copia entero.
    TooLarge { limit: usize },
}

impl WfpError {
    /// `true` si falló por falta de permisos (hace falta ser administrador).
    pub fn is_access_denied(&self) -> bool {
        matches!(self, Self::Api { code, .. }
            if *code == ERROR_ACCESS_DENIED.0 || *code == E_ACCESSDENIED.0 as u32)
    }

    /// `true` si falló porque la recogida de eventos de red está apagada
    /// (`FWP_E_NET_EVENTS_DISABLED`, `FWPM_ENGINE_COLLECT_NET_EVENTS` a 0).
    pub fn is_net_events_disabled(&self) -> bool {
        matches!(self, Self::Api { code, .. } if *code == FWP_E_NET_EVENTS_DISABLED.0 as u32)
    }

    /// El motivo, como datos: con el mensaje que da Windows para el código, si da alguno.
    pub fn reason(&self) -> WfpReason {
        match self {
            _ if self.is_access_denied() => WfpReason::AccessDenied,
            _ if self.is_net_events_disabled() => WfpReason::EventsDisabled,
            Self::Api { call, code } => WfpReason::Api {
                call: (*call).to_owned(),
                code: *code,
                message: windows_message(*code),
            },
            Self::TooLarge { limit } => WfpReason::TooLarge {
                max_mib: (limit / (1024 * 1024)) as u64,
            },
        }
    }
}

/// Lo que dice Windows de un código de WFP. Vacío si no dice nada.
fn windows_message(code: u32) -> String {
    // Los errores de Win32 son números pequeños; los demás ya son un HRESULT.
    let hresult = match u16::try_from(code) {
        Ok(_) => WIN32_ERROR(code).to_hresult(),
        Err(_) => HRESULT(code as i32),
    };
    hresult.message().trim().to_owned()
}

/// En español, para los tests y el desarrollo, y siempre con la función y el código.
impl fmt::Display for WfpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = self.reason();
        match (self, &reason) {
            (Self::Api { call, code }, WfpReason::AccessDenied | WfpReason::EventsDisabled) => {
                WfpReason::Api {
                    call: (*call).to_owned(),
                    code: *code,
                    message: reason.to_string(),
                }
                .fmt(f)
            }
            _ => reason.fmt(f),
        }
    }
}

impl std::error::Error for WfpError {}

/// Para propagarlo con `?` hacia quien lo enseña.
impl From<WfpError> for WfpReason {
    fn from(error: WfpError) -> Self {
        error.reason()
    }
}

impl From<OverBudget> for WfpError {
    fn from(_: OverBudget) -> Self {
        Self::TooLarge {
            limit: MAX_SNAPSHOT_BYTES,
        }
    }
}

fn check(call: &'static str, code: u32) -> Result<(), WfpError> {
    if code == 0 {
        Ok(())
    } else {
        Err(WfpError::Api { call, code })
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

/// Sesión con el motor de filtrado (BFE). No es dinámica: cerrarla no borra nada, porque nunca crea
/// nada.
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
        Self::open_with(None)
    }

    /// Abre una sesión con el motor local; sin `session`, una normal.
    fn open_with(session: Option<&FWPM_SESSION0>) -> Result<Self, WfpError> {
        let mut handle = HANDLE::default();
        // SAFETY: `serverName` tiene que ser nulo (motor local); sin credenciales (las del
        // hilo). `session` es nula o una sesión válida durante la llamada (WFP la copia), y
        // `handle` es una salida válida.
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                session.map(std::ptr::from_ref),
                &mut handle,
            )
        };
        check("FwpmEngineOpen0", code)?;
        Ok(Self { handle })
    }

    /// Recorre una enumeración por páginas y convierte cada entrada al modelo, cobrando lo que
    /// copia de `budget`.
    fn enumerate<T, R>(
        &self,
        api: &EnumApi<T>,
        convert: unsafe fn(&T, &mut Budget) -> Result<R, OverBudget>,
        budget: &mut Budget,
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
                    out.push(unsafe { convert(entry, budget) }?);
                }
            }
            if returned < PAGE {
                break;
            }
        }
        Ok(out)
    }

    pub fn providers(&self) -> Result<Vec<Provider>, WfpError> {
        self.enumerate(&PROVIDERS, convert::provider, &mut full_budget())
    }

    pub fn sublayers(&self) -> Result<Vec<SubLayer>, WfpError> {
        self.enumerate(&SUBLAYERS, convert::sublayer, &mut full_budget())
    }

    /// Todas las capas, con su clave y su `layerId` numérico (el que trae un descarte).
    pub fn layers(&self) -> Result<Vec<LayerInfo>, WfpError> {
        self.enumerate(&LAYERS, convert::layer, &mut full_budget())
    }

    /// Todos los filtros de todas las capas (también las `*_DISCARD`), con sus condiciones.
    pub fn filters(&self) -> Result<Vec<Filter>, WfpError> {
        self.enumerate(&FILTERS, convert::filter, &mut full_budget())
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
        let Some(filter) = (unsafe { filter.as_ref() }) else {
            return Ok(None);
        };
        // SAFETY: igual que arriba.
        Ok(Some(unsafe {
            convert::filter(filter, &mut full_budget())
        }?))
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
        // Un solo presupuesto para toda la foto.
        let budget = &mut full_budget();
        let parts = SnapshotParts {
            providers: self.enumerate(&PROVIDERS, convert::provider, budget)?,
            sublayers: self.enumerate(&SUBLAYERS, convert::sublayer, budget)?,
            layers: self.enumerate(&LAYERS, convert::layer, budget)?,
            filters: self.enumerate(&FILTERS, convert::filter, budget)?,
        };
        Ok(WfpSnapshot::new(parts))
    }
}

/// El presupuesto de una lectura: [`MAX_SNAPSHOT_BYTES`].
fn full_budget() -> Budget {
    Budget::new(MAX_SNAPSHOT_BYTES)
}

/// Abre el motor y saca una foto del estado de WFP ([`Engine::snapshot`]). Exige administrador.
pub fn snapshot() -> Result<WfpSnapshot, WfpError> {
    Engine::open()?.snapshot()
}
