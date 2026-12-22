//! Apoyo a los tests de administrador (feature `test-support`; `tests/README.md`, "Los tests
//! que crean filtros usan sesiones WFP dinámicas"). **Nunca entra en ReWALL**: solo lo activa
//! la feature `admin-tests` del crate `rewall-tests`.
//!
//! [`TestBlockSession`] abre una sesión **dinámica** (`FWPM_SESSION_FLAG_DYNAMIC`) y crea en
//! ella el proveedor y la subcapa **de los tests** (GUID de `CLAUDE.md`, nunca los de ReWALL)
//! y un único filtro de bloqueo, fijo: TCP hacia [`TEST_BLOCK_ADDR`]:[`TEST_BLOCK_PORT`]
//! (`192.0.2.1:9`, una dirección de documentación) en `ALE_AUTH_CONNECT_V4`. Lo único que se
//! puede pedir es que se limite además a un programa ([`TestBlockSession::open_for_app`]), así
//! que no se puede usar para bloquear otra cosa. Nada es persistente: Windows lo borra todo al
//! cerrar la sesión o si el proceso muere.

use std::net::Ipv4Addr;

use rewall_model::Guid;
use rewall_model::identity::{TEST_PROVIDER, TEST_SUBLAYER};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_EMPTY, FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWP_UINT32,
    FWP_VALUE0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_PROTOCOL,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_PROVIDER0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0,
    FWPM_SUBLAYER0, FwpmFilterAdd0, FwpmProviderAdd0, FwpmSubLayerAdd0,
};
use windows::core::{GUID, PWSTR};

use super::{Engine, WfpError, check};

/// La dirección que bloquea el filtro de prueba: `192.0.2.1`, reservada para documentación
/// (RFC 5737). Nadie la usa de verdad.
pub const TEST_BLOCK_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// El puerto que bloquea el filtro de prueba (TCP 9, *discard*).
pub const TEST_BLOCK_PORT: u16 = 9;

/// Peso de la subcapa de los tests: por encima de todo lo de Windows (que llega a `0xC000`) y
/// por debajo de la de ReWALL (`0xFFFF`).
pub const TEST_SUBLAYER_WEIGHT: u16 = 0xFFFE;

/// `IPPROTO_TCP`.
const IPPROTO_TCP: u8 = 6;

fn api_guid(guid: Guid) -> GUID {
    GUID::from_u128(guid.to_u128())
}

/// Un texto UTF-16 terminado en cero para `FWPM_DISPLAY_DATA0` (WFP lo copia).
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn display(name: &mut [u16], description: &mut [u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: PWSTR(name.as_mut_ptr()),
        description: PWSTR(description.as_mut_ptr()),
    }
}

/// Una sesión dinámica con el proveedor, la subcapa y el filtro de bloqueo de los tests. Al
/// soltarla se cierra el motor y Windows borra los tres.
#[derive(Debug)]
pub struct TestBlockSession {
    engine: Engine,
    filter_id: u64,
}

impl TestBlockSession {
    /// Abre la sesión dinámica y crea el proveedor, la subcapa y el filtro. Si algo falla, lo
    /// creado se borra al soltar el motor. Exige administrador.
    pub fn open() -> Result<Self, WfpError> {
        Self::open_with_app(None)
    }

    /// Como [`TestBlockSession::open`], pero el filtro lleva además la condición `ALE_APP_ID`
    /// igual a `app_id`: la ruta NT **tal cual**, sin tocar las mayúsculas, en UTF-16 terminado
    /// en cero (el *blob* que daría `FwpmGetAppIdFromFileName0`). Solo bloquea a ese programa.
    pub fn open_for_app(app_id: &str) -> Result<Self, WfpError> {
        Self::open_with_app(Some(app_id))
    }

    fn open_with_app(app_id: Option<&str>) -> Result<Self, WfpError> {
        let mut session_name = wide("ReWALL tests");
        let mut session_description = wide("Sesion dinamica de los tests de ReWALL");
        let session = FWPM_SESSION0 {
            displayData: display(&mut session_name, &mut session_description),
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..FWPM_SESSION0::default()
        };
        let engine = Engine::open_with(Some(&session))?;

        let mut provider_key = api_guid(TEST_PROVIDER);
        let mut provider_name = wide("ReWALL tests");
        let mut provider_description = wide("Proveedor de los tests de ReWALL (dinamico)");
        let provider = FWPM_PROVIDER0 {
            providerKey: provider_key,
            displayData: display(&mut provider_name, &mut provider_description),
            // Sin `FWPM_PROVIDER_FLAG_PERSISTENT`: dinámico.
            flags: 0,
            ..FWPM_PROVIDER0::default()
        };
        // SAFETY: motor abierto y un proveedor válido durante la llamada (WFP lo copia); sin
        // descriptor de seguridad (el de por defecto).
        check("FwpmProviderAdd0", unsafe {
            FwpmProviderAdd0(engine.handle, &provider, None)
        })?;

        let mut sublayer_name = wide("ReWALL tests");
        let mut sublayer_description = wide("Subcapa de los tests de ReWALL (dinamica)");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: api_guid(TEST_SUBLAYER),
            displayData: display(&mut sublayer_name, &mut sublayer_description),
            // Sin `FWPM_SUBLAYER_FLAG_PERSISTENT`: dinámica.
            flags: 0,
            providerKey: &mut provider_key,
            weight: TEST_SUBLAYER_WEIGHT,
            ..FWPM_SUBLAYER0::default()
        };
        // SAFETY: igual que arriba; `providerKey` apunta a `provider_key`, vivo.
        check("FwpmSubLayerAdd0", unsafe {
            FwpmSubLayerAdd0(engine.handle, &sublayer, None)
        })?;

        let mut conditions = vec![
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_CONDITION_VALUE0_0 { uint8: IPPROTO_TCP },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    // En orden de host, como pide WFP para una dirección v4 en `FWP_UINT32`.
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: u32::from(TEST_BLOCK_ADDR),
                    },
                },
            },
            FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT16,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint16: TEST_BLOCK_PORT,
                    },
                },
            },
        ];
        // Los bytes del *blob* y el propio `FWP_BYTE_BLOB` viven hasta el final de la función:
        // la condición solo guarda un puntero.
        let mut app_id_bytes: Vec<u8> = app_id
            .map(|path| wide(path).into_iter().flat_map(u16::to_le_bytes).collect())
            .unwrap_or_default();
        let mut app_id_blob = FWP_BYTE_BLOB {
            size: app_id_bytes.len() as u32,
            data: app_id_bytes.as_mut_ptr(),
        };
        if app_id.is_some() {
            conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        byteBlob: &mut app_id_blob,
                    },
                },
            });
        }
        let mut filter_name = wide("ReWALL tests: bloquear TCP a 192.0.2.1:9");
        let mut filter_description = wide("Filtro de prueba de los tests de ReWALL (dinamico)");
        let filter = FWPM_FILTER0 {
            // Clave nula: la genera BFE.
            displayData: display(&mut filter_name, &mut filter_description),
            // Bloqueo duro (sin derecho de escritura de la acción): solo un veto lo cambia.
            // Sin `FWPM_FILTER_FLAG_PERSISTENT` ni `BOOTTIME`: dinámico.
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            providerKey: &mut provider_key,
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: api_guid(TEST_SUBLAYER),
            // Peso vacío: lo calcula BFE.
            weight: FWP_VALUE0 {
                r#type: FWP_EMPTY,
                ..FWP_VALUE0::default()
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..FWPM_ACTION0::default()
            },
            ..FWPM_FILTER0::default()
        };
        let mut filter_id = 0u64;
        // SAFETY: motor abierto y un filtro válido durante la llamada (WFP lo copia): sus
        // punteros (`displayData`, `providerKey`, `filterCondition` con
        // `numFilterConditions` condiciones, y la de `ALE_APP_ID` con `app_id_blob`, cuyo
        // `size` es el de `app_id_bytes`) apuntan a datos vivos. `filter_id` es una salida
        // válida.
        check("FwpmFilterAdd0", unsafe {
            FwpmFilterAdd0(engine.handle, &filter, None, Some(&mut filter_id))
        })?;
        Ok(Self { engine, filter_id })
    }

    /// El `filterId` del filtro de bloqueo: el que traerá el descarte.
    pub fn filter_id(&self) -> u64 {
        self.filter_id
    }

    /// El motor de la sesión, para leer WFP mientras sigue abierta.
    pub fn engine(&self) -> &Engine {
        &self.engine
    }
}
