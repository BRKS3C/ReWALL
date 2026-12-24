//! De las estructuras de WFP (`FWPM_*`) al modelo.
//!
//! Cada función copia lo que necesita: ningún puntero de WFP sale de aquí. Lo que el modelo no
//! conoce se guarda como desconocido y nunca hace fallar, igual que `rewall-netsh` con el XML:
//! una acción o una comparación nuevas quedan en `Unknown` con su número, y un valor que no se
//! puede leer, en [`ConditionValue::Unknown`] con el nombre de su tipo.
//!
//! Lo que se copia se cobra antes de un [`Budget`]: los datos los escriben otros productos (P3
//! en `THREAT-MODEL.md`), y un nombre, un blob o una lista de condiciones enormes no pueden
//! inflar sin tope la memoria del lector.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rewall_model::{
    ActionType, Condition, ConditionValue, Direction, Filter, FilterAction, Flags, Guid, Key,
    LayerInfo, MatchType, NetEvent, NetEventKind, Provider, RequestedWeight, SubLayer, UtcTime,
};
use windows::Wdk::System::SystemServices::RtlValidRelativeSecurityDescriptor;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_BYTE_ARRAY6_TYPE, FWP_BYTE_ARRAY16_TYPE, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_VALUE0, FWP_DATA_TYPE, FWP_DOUBLE, FWP_EMPTY, FWP_FLOAT, FWP_INT8, FWP_INT16,
    FWP_INT32, FWP_INT64, FWP_IP_VERSION, FWP_IP_VERSION_V4, FWP_IP_VERSION_V6, FWP_MATCH_TYPE,
    FWP_RANGE_TYPE, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_SID, FWP_TOKEN_ACCESS_INFORMATION_TYPE,
    FWP_TOKEN_INFORMATION_TYPE, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_UINT64,
    FWP_UNICODE_STRING_TYPE, FWP_V4_ADDR_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWPM_ACTION0,
    FWPM_FILTER_CONDITION0, FWPM_FILTER0, FWPM_LAYER0, FWPM_NET_EVENT_FLAG_APP_ID_SET,
    FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET, FWPM_NET_EVENT_FLAG_IP_VERSION_SET,
    FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET, FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET,
    FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET, FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET,
    FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET, FWPM_NET_EVENT_FLAG_USER_ID_SET,
    FWPM_NET_EVENT_TYPE_CAPABILITY_DROP, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_NET_EVENT5,
    FWPM_PROVIDER0, FWPM_SUBLAYER0,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SACL_SECURITY_INFORMATION, SID,
};
use windows::core::{GUID, PWSTR};

use crate::sid::{self, LocalString};

/// Bytes que quedan por copiar en una lectura de WFP. Cada objeto, condición, texto y blob se
/// cobra **antes** de copiarlo.
#[derive(Debug)]
pub(super) struct Budget {
    left: usize,
}

/// Se acabó el presupuesto: lo que queda no se copia.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OverBudget;

type Converted<T> = Result<T, OverBudget>;

impl Budget {
    pub(super) const fn new(bytes: usize) -> Self {
        Self { left: bytes }
    }

    pub(super) fn take(&mut self, bytes: usize) -> Converted<()> {
        self.left = self.left.checked_sub(bytes).ok_or(OverBudget)?;
        Ok(())
    }

    /// Lo que ocupan en el modelo `count` objetos de tipo `T`.
    pub(super) fn take_items<T>(&mut self, count: usize) -> Converted<()> {
        self.take(count.checked_mul(size_of::<T>()).ok_or(OverBudget)?)
    }
}

pub(super) fn guid(g: &GUID) -> Guid {
    Guid::from_u128(g.to_u128())
}

fn key(g: &GUID) -> Key {
    Key::Guid(guid(g))
}

/// # Safety
/// `p` es nulo o apunta a un GUID válido.
unsafe fn key_opt(p: *const GUID) -> Option<Key> {
    // SAFETY: lo garantiza quien llama.
    unsafe { p.as_ref() }.map(key)
}

/// Lo más que se copia de un nombre o una descripción, en unidades UTF-16: ninguno de verdad llega,
/// y lo que se cuenta de ellos tiene que caber holgado en el protocolo (`rewall_ipc::MAX_TEXT_BYTES`):
/// los escribe otro producto, y uno enorme dejaba sin `status` ni `explain` por el pipe.
const MAX_LABEL_UNITS: usize = 1024;

/// Copia unidades UTF-16; las mal formadas se cambian por `�`.
fn lossy(wide: &[u16], budget: &mut Budget) -> Converted<String> {
    // En UTF-8, cada unidad UTF-16 ocupa como mucho 3 bytes.
    budget.take(wide.len().saturating_mul(3))?;
    Ok(String::from_utf16_lossy(wide))
}

/// Copia una cadena de WFP entera; vacía si es nula. Los UTF-16 mal formados se cambian por `�`.
///
/// # Safety
/// `p` es nulo o apunta a una cadena UTF-16 terminada en cero que sigue viva.
unsafe fn text(p: PWSTR, budget: &mut Budget) -> Converted<String> {
    if p.is_null() {
        return Ok(String::new());
    }
    // SAFETY: lo garantiza quien llama. `as_wide` solo busca el cero final: no copia nada.
    lossy(unsafe { p.as_wide() }, budget)
}

/// Como [`text`], para un nombre o una descripción que se enseñan: como mucho
/// [`MAX_LABEL_UNITS`], con `…` si se corta.
///
/// # Safety
/// Como en [`text`].
unsafe fn label(p: PWSTR, budget: &mut Budget) -> Converted<String> {
    if p.is_null() {
        return Ok(String::new());
    }
    // SAFETY: lo garantiza quien llama. `as_wide` solo busca el cero final: no copia nada.
    let wide = unsafe { p.as_wide() };
    let Some(mut kept) = wide
        .get(..MAX_LABEL_UNITS)
        .filter(|_| wide.len() > MAX_LABEL_UNITS)
    else {
        return lossy(wide, budget);
    };
    // Sin partir un par de sustitutos.
    if let [rest @ .., 0xD800..=0xDBFF] = kept {
        kept = rest;
    }
    let mut text = lossy(kept, budget)?;
    budget.take('…'.len_utf8())?;
    text.push('…');
    Ok(text)
}

/// Copia un valor al que apunta WFP.
///
/// # Safety
/// `p` es nulo o apunta a un `T` válido.
unsafe fn copied<T: Copy>(p: *const T) -> Option<T> {
    // SAFETY: lo garantiza quien llama.
    unsafe { p.as_ref() }.copied()
}

/// Los bytes de un *blob* de WFP (vacío si no tiene datos), sin copiarlos.
///
/// # Safety
/// `b.data` es nulo o apunta a `b.size` bytes que siguen vivos.
unsafe fn blob_bytes(b: &FWP_BYTE_BLOB) -> &[u8] {
    if b.data.is_null() || b.size == 0 {
        return &[];
    }
    // SAFETY: lo garantiza quien llama.
    unsafe { std::slice::from_raw_parts(b.data, b.size as usize) }
}

/// # Safety
/// `p` es nulo o apunta a un `FWP_BYTE_BLOB` válido (ver [`blob_bytes`]).
unsafe fn blob(p: *const FWP_BYTE_BLOB, budget: &mut Budget) -> Converted<Option<Vec<u8>>> {
    // SAFETY: lo garantiza quien llama.
    let Some(b) = (unsafe { p.as_ref() }) else {
        return Ok(None);
    };
    // SAFETY: lo garantiza quien llama.
    let bytes = unsafe { blob_bytes(b) };
    budget.take(bytes.len())?;
    Ok(Some(bytes.to_vec()))
}

/// Un SID como texto (`S-1-5-18`). `Ok(None)` si no es válido.
///
/// # Safety
/// `p` es nulo o apunta a un SID de WFP: al menos sus 8 bytes de cabecera y las
/// subautoridades que dice tener.
unsafe fn sid_text(p: *const SID, budget: &mut Budget) -> Converted<Option<String>> {
    // SAFETY: lo garantiza quien llama; un puntero nulo da `None`.
    let Some(out) = (unsafe { sid::to_local_string(PSID(p.cast_mut().cast())) }) else {
        return Ok(None);
    };
    // SAFETY: `out` es una cadena terminada en cero.
    unsafe { text(out.0, budget) }.map(Some)
}

/// Un descriptor de seguridad (un *blob* en formato autorrelativo) como SDDL
/// (`O:LSD:(A;;CC;;;…)`). `Ok(None)` si no es válido.
///
/// # Safety
/// `p` es nulo o apunta a un `FWP_BYTE_BLOB` válido (ver [`blob_bytes`]).
unsafe fn security_descriptor_text(
    p: *const FWP_BYTE_BLOB,
    budget: &mut Budget,
) -> Converted<Option<String>> {
    // SAFETY: lo garantiza quien llama.
    let Some(b) = (unsafe { p.as_ref() }) else {
        return Ok(None);
    };
    // SAFETY: lo garantiza quien llama.
    let bytes = unsafe { blob_bytes(b) };
    let Ok(len) = u32::try_from(bytes.len()) else {
        return Ok(None);
    };
    if len == 0 {
        return Ok(None);
    }
    let sd = PSECURITY_DESCRIPTOR(bytes.as_ptr().cast_mut().cast::<c_void>());
    // SAFETY: comprueba que el descriptor y todo lo que señala (propietario, grupo y ACL) caben
    // en los `len` bytes del blob; solo lee dentro de ellos.
    if unsafe { RtlValidRelativeSecurityDescriptor(sd, len, 0) } == 0 {
        return Ok(None);
    }
    let what = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | SACL_SECURITY_INFORMATION;
    let mut out = LocalString(PWSTR::null());
    // SAFETY: descriptor validado arriba y una salida válida, que libera `out`.
    let converted = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            what,
            &mut out.0,
            None,
        )
    };
    if converted.is_err() {
        return Ok(None);
    }
    // SAFETY: si tuvo éxito, `out` es una cadena terminada en cero.
    unsafe { text(out.0, budget) }.map(Some)
}

/// Nombres de `FWP_DATA_TYPE` (`fwptypes.h`), para los valores que no se pueden leer.
const DATA_TYPES: &[(FWP_DATA_TYPE, &str)] = &[
    (FWP_EMPTY, "FWP_EMPTY"),
    (FWP_UINT8, "FWP_UINT8"),
    (FWP_UINT16, "FWP_UINT16"),
    (FWP_UINT32, "FWP_UINT32"),
    (FWP_UINT64, "FWP_UINT64"),
    (FWP_INT8, "FWP_INT8"),
    (FWP_INT16, "FWP_INT16"),
    (FWP_INT32, "FWP_INT32"),
    (FWP_INT64, "FWP_INT64"),
    (FWP_FLOAT, "FWP_FLOAT"),
    (FWP_DOUBLE, "FWP_DOUBLE"),
    (FWP_BYTE_ARRAY16_TYPE, "FWP_BYTE_ARRAY16_TYPE"),
    (FWP_BYTE_BLOB_TYPE, "FWP_BYTE_BLOB_TYPE"),
    (FWP_SID, "FWP_SID"),
    (FWP_SECURITY_DESCRIPTOR_TYPE, "FWP_SECURITY_DESCRIPTOR_TYPE"),
    (FWP_TOKEN_INFORMATION_TYPE, "FWP_TOKEN_INFORMATION_TYPE"),
    (
        FWP_TOKEN_ACCESS_INFORMATION_TYPE,
        "FWP_TOKEN_ACCESS_INFORMATION_TYPE",
    ),
    (FWP_UNICODE_STRING_TYPE, "FWP_UNICODE_STRING_TYPE"),
    (FWP_BYTE_ARRAY6_TYPE, "FWP_BYTE_ARRAY6_TYPE"),
    (FWP_V4_ADDR_MASK, "FWP_V4_ADDR_MASK"),
    (FWP_V6_ADDR_MASK, "FWP_V6_ADDR_MASK"),
    (FWP_RANGE_TYPE, "FWP_RANGE_TYPE"),
];

/// Nombre de un tipo de dato, o su número si no está en la tabla.
pub(super) fn data_type_name(data_type: FWP_DATA_TYPE) -> String {
    DATA_TYPES
        .iter()
        .find(|(t, _)| *t == data_type)
        .map_or_else(|| data_type.0.to_string(), |(_, n)| (*n).to_owned())
}

/// Un valor que no se pueden leer (de token, de un tipo desconocido o con un puntero nulo).
fn unknown(data_type: FWP_DATA_TYPE) -> ConditionValue {
    ConditionValue::Unknown {
        data_type: data_type_name(data_type),
        raw: String::new(),
    }
}

/// Lee los miembros que comparten las uniones de `FWP_VALUE0` y `FWP_CONDITION_VALUE0`: las dos
/// tienen los mismos campos, salvo las máscaras de dirección y el rango, que solo están en la de
/// las condiciones. Se expande dentro de un bloque `unsafe` de una función que devuelve
/// `Converted<_>` (el `?` sale con `OverBudget`) y solo lee el miembro que indica el tipo.
macro_rules! common_value {
    ($data_type:expr, $union:expr, $budget:expr) => {{
        let u = &$union;
        match $data_type {
            FWP_EMPTY => Some(ConditionValue::Empty),
            FWP_UINT8 => Some(ConditionValue::U8(u.uint8)),
            FWP_UINT16 => Some(ConditionValue::U16(u.uint16)),
            FWP_UINT32 => Some(ConditionValue::U32(u.uint32)),
            FWP_UINT64 => copied(u.uint64).map(ConditionValue::U64),
            FWP_INT8 => Some(ConditionValue::I8(u.int8)),
            FWP_INT16 => Some(ConditionValue::I16(u.int16)),
            FWP_INT32 => Some(ConditionValue::I32(u.int32)),
            FWP_INT64 => copied(u.int64).map(ConditionValue::I64),
            FWP_FLOAT => Some(ConditionValue::F32(u.float32)),
            FWP_DOUBLE => copied(u.double64).map(ConditionValue::F64),
            FWP_BYTE_ARRAY16_TYPE => {
                copied(u.byteArray16).map(|a| ConditionValue::ByteArray16(a.byteArray16))
            }
            FWP_BYTE_ARRAY6_TYPE => {
                copied(u.byteArray6).map(|a| ConditionValue::ByteArray6(a.byteArray6))
            }
            FWP_BYTE_BLOB_TYPE => blob(u.byteBlob, $budget)?.map(ConditionValue::Blob),
            FWP_SID => sid_text(u.sid, $budget)?.map(ConditionValue::Sid),
            FWP_SECURITY_DESCRIPTOR_TYPE => {
                security_descriptor_text(u.sd, $budget)?.map(ConditionValue::SecurityDescriptor)
            }
            FWP_UNICODE_STRING_TYPE if !u.unicodeString.is_null() => {
                Some(ConditionValue::String(text(u.unicodeString, $budget)?))
            }
            _ => None,
        }
    }};
}

/// Un `FWP_VALUE0` (por ejemplo, un extremo de un rango).
///
/// # Safety
/// `v` viene de WFP: el miembro de la unión que indica `type` es el válido, y sus punteros son
/// válidos o nulos.
unsafe fn value0(v: &FWP_VALUE0, budget: &mut Budget) -> Converted<ConditionValue> {
    // SAFETY: solo se lee el miembro que indica `type` (contrato de la función).
    let value = unsafe { common_value!(v.r#type, v.Anonymous, budget) };
    Ok(value.unwrap_or_else(|| unknown(v.r#type)))
}

/// El valor de una condición.
///
/// # Safety
/// Igual que [`value0`].
pub(super) unsafe fn condition_value(
    v: &FWP_CONDITION_VALUE0,
    budget: &mut Budget,
) -> Converted<ConditionValue> {
    let u = &v.Anonymous;
    // SAFETY: solo se lee el miembro que indica `type` (contrato de la función).
    let value = unsafe {
        match v.r#type {
            FWP_V4_ADDR_MASK => copied(u.v4AddrMask).map(|m| ConditionValue::V4AddrMask {
                addr: Ipv4Addr::from(m.addr),
                mask: Ipv4Addr::from(m.mask),
            }),
            FWP_V6_ADDR_MASK => copied(u.v6AddrMask)
                .filter(|m| m.prefixLength <= 128)
                .map(|m| ConditionValue::V6AddrMask {
                    addr: Ipv6Addr::from(m.addr),
                    prefix_len: m.prefixLength,
                }),
            FWP_RANGE_TYPE => match u.rangeValue.as_ref() {
                Some(r) => {
                    budget.take_items::<ConditionValue>(2)?;
                    Some(ConditionValue::Range {
                        low: Box::new(value0(&r.valueLow, budget)?),
                        high: Box::new(value0(&r.valueHigh, budget)?),
                    })
                }
                None => None,
            },
            other => common_value!(other, *u, budget),
        }
    };
    Ok(value.unwrap_or_else(|| unknown(v.r#type)))
}

fn match_type(m: FWP_MATCH_TYPE) -> MatchType {
    u32::try_from(m.0).map_or_else(|_| MatchType::Unknown(m.0.to_string()), MatchType::from_raw)
}

/// # Safety
/// Igual que [`condition_value`].
unsafe fn condition(c: &FWPM_FILTER_CONDITION0, budget: &mut Budget) -> Converted<Condition> {
    Ok(Condition {
        field: key(&c.fieldKey),
        match_type: match_type(c.matchType),
        // SAFETY: lo garantiza quien llama.
        value: unsafe { condition_value(&c.conditionValue, budget) }?,
    })
}

/// Peso pedido: `FWP_EMPTY` (lo calcula BFE), `FWP_UINT8` (rango) o `FWP_UINT64` (exacto).
///
/// # Safety
/// Igual que [`value0`].
unsafe fn requested_weight(w: &FWP_VALUE0) -> RequestedWeight {
    // SAFETY: solo se lee el miembro que indica `type` (contrato de la función).
    unsafe {
        match w.r#type {
            FWP_EMPTY => RequestedWeight::Auto,
            FWP_UINT8 => RequestedWeight::Range(w.Anonymous.uint8),
            FWP_UINT64 => copied(w.Anonymous.uint64).map_or_else(
                || RequestedWeight::Unknown("FWP_UINT64".to_owned()),
                RequestedWeight::Exact,
            ),
            other => RequestedWeight::Unknown(data_type_name(other)),
        }
    }
}

/// Peso que calculó BFE: siempre un `FWP_UINT64`; 0 si no lo es.
///
/// # Safety
/// Igual que [`value0`].
unsafe fn effective_weight(w: &FWP_VALUE0) -> u64 {
    if w.r#type != FWP_UINT64 {
        return 0;
    }
    // SAFETY: el tipo dice que el miembro válido es `uint64`, un puntero válido o nulo.
    unsafe { copied(w.Anonymous.uint64) }.unwrap_or(0)
}

fn action(a: &FWPM_ACTION0) -> FilterAction {
    let action_type = ActionType::from_raw(a.r#type.0);
    // Como en netsh: la clave del callout solo cuenta en las acciones de callout.
    let callout_key = action_type.is_callout().then(|| {
        // SAFETY: los dos miembros de la unión (`filterType` y `calloutKey`) son GUID: leer
        // cualquiera de ellos es leer 16 bytes inicializados.
        key(unsafe { &a.Anonymous.calloutKey })
    });
    FilterAction {
        action_type,
        callout_key,
    }
}

/// # Safety
/// `p` viene de WFP (`FwpmProviderEnum0`) y sigue viva: sus punteros son válidos o nulos.
pub(super) unsafe fn provider(p: &FWPM_PROVIDER0, budget: &mut Budget) -> Converted<Provider> {
    budget.take_items::<Provider>(1)?;
    // SAFETY (los tres bloques): lo garantiza quien llama.
    let service = unsafe { label(p.serviceName, budget) }?;
    Ok(Provider {
        key: key(&p.providerKey),
        name: unsafe { label(p.displayData.name, budget) }?,
        description: unsafe { label(p.displayData.description, budget) }?,
        flags: Flags::new(p.flags),
        service_name: (!service.is_empty()).then_some(service),
    })
}

/// # Safety
/// `s` viene de WFP (`FwpmSubLayerEnum0`) y sigue viva: sus punteros son válidos o nulos.
pub(super) unsafe fn sublayer(s: &FWPM_SUBLAYER0, budget: &mut Budget) -> Converted<SubLayer> {
    budget.take_items::<SubLayer>(1)?;
    // SAFETY (los tres bloques): lo garantiza quien llama.
    Ok(SubLayer {
        key: key(&s.subLayerKey),
        name: unsafe { label(s.displayData.name, budget) }?,
        description: unsafe { label(s.displayData.description, budget) }?,
        flags: Flags::new(s.flags),
        provider_key: unsafe { key_opt(s.providerKey) },
        weight: s.weight,
    })
}

/// # Safety
/// `l` viene de WFP (`FwpmLayerEnum0`) y sigue viva: sus punteros son válidos o nulos.
pub(super) unsafe fn layer(l: &FWPM_LAYER0, budget: &mut Budget) -> Converted<LayerInfo> {
    budget.take_items::<LayerInfo>(1)?;
    Ok(LayerInfo {
        key: key(&l.layerKey),
        layer_id: l.layerId,
        // SAFETY: lo garantiza quien llama.
        name: unsafe { label(l.displayData.name, budget) }?,
    })
}

/// # Safety
/// `f` viene de WFP (`FwpmFilterEnum0` o `FwpmFilterGetById0`) y sigue viva: sus punteros son
/// válidos o nulos, y `filterCondition` tiene `numFilterConditions` condiciones.
pub(super) unsafe fn filter(f: &FWPM_FILTER0, budget: &mut Budget) -> Converted<Filter> {
    budget.take_items::<Filter>(1)?;
    let conditions = if f.filterCondition.is_null() || f.numFilterConditions == 0 {
        Vec::new()
    } else {
        let count = f.numFilterConditions as usize;
        // Se cobran antes de mirar el array: un número absurdo para aquí.
        budget.take_items::<Condition>(count)?;
        // SAFETY: lo garantiza quien llama.
        let list = unsafe { std::slice::from_raw_parts(f.filterCondition, count) };
        list.iter()
            // SAFETY: cada condición viene de WFP y vive con el filtro.
            .map(|c| unsafe { condition(c, budget) })
            .collect::<Converted<Vec<_>>>()?
    };
    // SAFETY (los bloques de abajo): lo garantiza quien llama.
    Ok(Filter {
        filter_id: f.filterId,
        key: key(&f.filterKey),
        name: unsafe { label(f.displayData.name, budget) }?,
        description: unsafe { label(f.displayData.description, budget) }?,
        flags: Flags::new(f.flags.0),
        provider_key: unsafe { key_opt(f.providerKey) },
        layer_key: key(&f.layerKey),
        sublayer_key: key(&f.subLayerKey),
        weight: unsafe { requested_weight(&f.weight) },
        effective_weight: unsafe { effective_weight(&f.effectiveWeight) },
        action: action(&f.action),
        conditions,
    })
}

/// El texto UTF-16LE de un *blob* (el `appId` de un evento): hasta el primer cero, con los
/// UTF-16 mal formados cambiados por `�`. `None` si no tiene datos o queda vacío. Si el blob
/// tiene un número impar de bytes, el último no cuenta.
///
/// # Safety
/// Como en [`blob_bytes`].
unsafe fn blob_utf16(b: &FWP_BYTE_BLOB, budget: &mut Budget) -> Converted<Option<String>> {
    // SAFETY: lo garantiza quien llama.
    let bytes = unsafe { blob_bytes(b) };
    // En UTF-8, cada unidad UTF-16 (2 bytes) ocupa como mucho 3 bytes.
    budget.take((bytes.len() / 2).saturating_mul(3))?;
    // Se lee byte a byte: los datos del blob no tienen por qué estar alineados a 2.
    let (pairs, _odd) = bytes.as_chunks::<2>();
    let units = pairs
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&unit| unit != 0);
    let text: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    Ok((!text.is_empty()).then_some(text))
}

/// Una dirección de la cabecera de un evento, según su versión de IP: `v4` es el `UINT32` en
/// orden de host y `v6`, los 16 bytes en orden de red. Solo se llama a la que toca.
fn address(
    version: Option<FWP_IP_VERSION>,
    v4: impl FnOnce() -> u32,
    v6: impl FnOnce() -> [u8; 16],
) -> Option<IpAddr> {
    match version? {
        FWP_IP_VERSION_V4 => Some(IpAddr::V4(Ipv4Addr::from(v4()))),
        FWP_IP_VERSION_V6 => Some(IpAddr::V6(Ipv6Addr::from(v6()))),
        _ => None,
    }
}

/// Un evento de red (`FWPM_NET_EVENT5`). De la cabecera solo se copian los campos que marcan
/// sus flags (`FWPM_NET_EVENT_FLAG_*`); los demás quedan en `None`. Una dirección necesita
/// además `IP_VERSION_SET` y una versión v4 o v6 (documentación de `FWPM_NET_EVENT_HEADER3`).
/// Un tipo de evento que el modelo no distingue, o un descarte sin sus datos, queda en
/// [`NetEventKind::Other`] con su número.
///
/// # Safety
/// `e` viene de WFP (`FwpmNetEventEnum5` o el *callback* de `FwpmNetEventSubscribe4`) y sigue
/// viva: sus punteros son válidos o nulos, los *blobs* tienen los bytes que dicen y el miembro
/// de la unión que indica `type` apunta a datos de ese tipo.
pub(super) unsafe fn net_event(e: &FWPM_NET_EVENT5, budget: &mut Budget) -> Converted<NetEvent> {
    budget.take_items::<NetEvent>(1)?;
    let h = &e.header;
    let has = |bit: u32| h.flags & bit != 0;
    let version = has(FWPM_NET_EVENT_FLAG_IP_VERSION_SET).then_some(h.ipVersion);
    let local_addr = if has(FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) {
        address(
            version,
            // SAFETY (los dos): se lee el miembro de la unión que dice `ipVersion`; los dos son
            // datos simples (un `u32` y 16 bytes).
            || unsafe { h.Anonymous1.localAddrV4 },
            || unsafe { h.Anonymous1.localAddrV6.byteArray16 },
        )
    } else {
        None
    };
    let remote_addr = if has(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) {
        address(
            version,
            // SAFETY (los dos): igual que arriba.
            || unsafe { h.Anonymous2.remoteAddrV4 },
            || unsafe { h.Anonymous2.remoteAddrV6.byteArray16 },
        )
    } else {
        None
    };
    let app_id = if has(FWPM_NET_EVENT_FLAG_APP_ID_SET) {
        // SAFETY: lo garantiza quien llama.
        unsafe { blob_utf16(&h.appId, budget) }?
    } else {
        None
    };
    let user_sid = if has(FWPM_NET_EVENT_FLAG_USER_ID_SET) {
        // SAFETY: lo garantiza quien llama: con la flag, `userId` es nulo o un SID de WFP.
        unsafe { sid_text(h.userId, budget) }?
    } else {
        None
    };
    let package_sid = if has(FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET) {
        // SAFETY: igual que `userId`.
        unsafe { sid_text(h.packageSid, budget) }?
    } else {
        None
    };
    // El número de tipo, para el modelo: los valores de `FWPM_NET_EVENT_TYPE` son pequeños y
    // positivos; uno negativo se guarda con sus mismos bits.
    let raw_type = e.r#type.0 as u32;
    let kind = match e.r#type {
        FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => {
            // SAFETY: con este tipo, el miembro válido de la unión es `classifyDrop`, nulo o un
            // puntero vivo (lo garantiza quien llama).
            match unsafe { e.Anonymous.classifyDrop.as_ref() } {
                Some(d) => NetEventKind::ClassifyDrop {
                    filter_id: d.filterId,
                    layer_id: d.layerId,
                    direction: Direction::from_raw(d.msFwpDirection),
                    is_loopback: d.isLoopback.as_bool(),
                    reauth_reason: d.reauthReason,
                    original_profile: d.originalProfile,
                    current_profile: d.currentProfile,
                },
                None => NetEventKind::Other(raw_type),
            }
        }
        FWPM_NET_EVENT_TYPE_CAPABILITY_DROP => {
            // SAFETY: igual que arriba, con `capabilityDrop`.
            match unsafe { e.Anonymous.capabilityDrop.as_ref() } {
                Some(d) => NetEventKind::CapabilityDrop {
                    capability: d.networkCapabilityId.0 as u32,
                    filter_id: d.filterId,
                    is_loopback: d.isLoopback.as_bool(),
                },
                None => NetEventKind::Other(raw_type),
            }
        }
        _ => NetEventKind::Other(raw_type),
    };
    let filetime =
        (u64::from(h.timeStamp.dwHighDateTime) << 32) | u64::from(h.timeStamp.dwLowDateTime);
    Ok(NetEvent {
        time: UtcTime::from_filetime(filetime),
        kind,
        ip_protocol: has(FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET).then_some(h.ipProtocol),
        local_addr,
        remote_addr,
        local_port: has(FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET).then_some(h.localPort),
        remote_port: has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET).then_some(h.remotePort),
        app_id,
        user_sid,
        package_sid,
    })
}
