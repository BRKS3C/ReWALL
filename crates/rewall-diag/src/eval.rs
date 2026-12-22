//! Evaluador de condiciones con lógica de tres valores (`PLANS.md`, "Simulador de arbitraje").
//!
//! - Campos de la fase 1: `ALE_APP_ID` (sin distinguir mayúsculas ASCII; las demás letras, como
//!   dice [`crate::appid`]), protocolo, direcciones y
//!   puertos local y remoto, `ALE_PACKAGE_ID`, las flags de loopback (`FWPM_CONDITION_FLAGS`) y
//!   la dirección del tráfico. Cualquier otro campo (`ALE_USER_ID` con descriptor de seguridad,
//!   interfaz, perfil…) da [`Truth::Depends`].
//! - Todos los `FWP_MATCH_*` para los tipos de valor del modelo. Una comparación que no tiene
//!   sentido para el tipo (mayor que en un texto, flags en una dirección…) da `Depends`: WFP no
//!   deja crear esos filtros, y si uno llega así, ReWALL no inventa qué haría.
//! - Condiciones del mismo campo: O. De campos distintos: Y (documentación de `FWPM_FILTER0`).
//!   Un filtro sin condiciones coincide con todo.
//! - Un dato que la consulta no sabe da `Depends`, salvo que la condición se cumpla para
//!   cualquier valor (un rango que cubre todo el tipo o una máscara de longitud 0).

use std::collections::HashMap;
use std::net::IpAddr;

use rewall_model::{Condition, ConditionValue, Direction, Key, MatchType, wellknown as wk};

use crate::appid::{app_id_matches, letter_case_mismatch};
use crate::query::{Query, Truth};

/// `FWP_CONDITION_FLAG_*` de loopback (`fwptypes.h`, SDK 10.0.26100).
pub(crate) mod flag {
    pub const IS_LOOPBACK: u64 = 0x0000_0001;
    pub const IS_APPCONTAINER_LOOPBACK: u64 = 0x0040_0000;
    pub const IS_NON_APPCONTAINER_LOOPBACK: u64 = 0x0080_0000;
}

/// `FWP_DIRECTION` (`fwptypes.h`): el valor de `FWPM_CONDITION_DIRECTION`. No es el
/// `msFwpDirection` de los eventos (`0x3900`/`0x3901`).
const FWP_DIRECTION_OUTBOUND: u64 = 0;
const FWP_DIRECTION_INBOUND: u64 = 1;

/// Resultado de evaluar las condiciones de un filtro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterMatch {
    pub truth: Truth,
    /// Si `truth` es `Depends`, los campos que lo dejan así (sin repetir, en el orden de las
    /// condiciones).
    pub unknown_fields: Vec<Key>,
}

/// Campos que el evaluador sabe mirar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    AppId,
    Protocol,
    RemoteAddr,
    LocalAddr,
    RemotePort,
    LocalPort,
    PackageId,
    Flags,
    Direction,
    Other,
}

fn field_of(key: &Key) -> Field {
    let Some(guid) = key.guid() else {
        return Field::Other;
    };
    match guid {
        g if g == wk::FWPM_CONDITION_ALE_APP_ID => Field::AppId,
        g if g == wk::FWPM_CONDITION_IP_PROTOCOL => Field::Protocol,
        g if g == wk::FWPM_CONDITION_IP_REMOTE_ADDRESS
            || g == wk::FWPM_CONDITION_IP_REMOTE_ADDRESS_V4
            || g == wk::FWPM_CONDITION_IP_REMOTE_ADDRESS_V6 =>
        {
            Field::RemoteAddr
        }
        g if g == wk::FWPM_CONDITION_IP_LOCAL_ADDRESS
            || g == wk::FWPM_CONDITION_IP_LOCAL_ADDRESS_V4
            || g == wk::FWPM_CONDITION_IP_LOCAL_ADDRESS_V6 =>
        {
            Field::LocalAddr
        }
        g if g == wk::FWPM_CONDITION_IP_REMOTE_PORT => Field::RemotePort,
        g if g == wk::FWPM_CONDITION_IP_LOCAL_PORT => Field::LocalPort,
        g if g == wk::FWPM_CONDITION_ALE_PACKAGE_ID => Field::PackageId,
        g if g == wk::FWPM_CONDITION_FLAGS => Field::Flags,
        g if g == wk::FWPM_CONDITION_DIRECTION => Field::Direction,
        _ => Field::Other,
    }
}

/// Un dato conocido de la consulta, listo para comparar.
enum Known<'a> {
    Int(u64),
    Addr(IpAddr),
    /// Texto que se compara sin distinguir mayúsculas (ruta NT, SID).
    Text(&'a str),
}

/// Evalúa una condición contra la consulta.
pub fn eval_condition(condition: &Condition, query: &Query) -> Truth {
    let field = field_of(&condition.field);
    let known = match field {
        Field::AppId => query.app_id.as_deref().map(Known::Text),
        Field::Protocol => query.ip_protocol.map(|p| Known::Int(p.into())),
        Field::RemoteAddr => query.remote_addr.map(Known::Addr),
        Field::LocalAddr => query.local_addr.map(Known::Addr),
        Field::RemotePort => query.remote_port.map(|p| Known::Int(p.into())),
        Field::LocalPort => query.local_port.map(|p| Known::Int(p.into())),
        Field::PackageId => query.package_sid.as_deref().map(Known::Text),
        Field::Direction => match query.direction {
            Some(Direction::Outbound) => Some(Known::Int(FWP_DIRECTION_OUTBOUND)),
            Some(Direction::Inbound) => Some(Known::Int(FWP_DIRECTION_INBOUND)),
            _ => None,
        },
        Field::Flags => return eval_flags(query.loopback, &condition.match_type, &condition.value),
        Field::Other => return Truth::Depends,
    };
    match known {
        Some(Known::Int(q)) => compare_int(q, &condition.match_type, &condition.value),
        Some(Known::Addr(q)) => compare_addr(q, &condition.match_type, &condition.value),
        Some(Known::Text(q)) => compare_text(q, &condition.match_type, &condition.value),
        None => unknown_value(&condition.match_type, &condition.value),
    }
}

/// Evalúa las condiciones de un campo, que se combinan con O.
pub fn eval_field<'a>(conditions: impl IntoIterator<Item = &'a Condition>, query: &Query) -> Truth {
    conditions
        .into_iter()
        .fold(Truth::No, |acc, c| acc.or(eval_condition(c, query)))
}

/// Si una condición pide un programa cuya ruta solo se diferencia de la de la consulta en las
/// mayúsculas, la primera letra que lo impide ([`letter_case_mismatch`]).
pub(crate) fn condition_letter_case(condition: &Condition, query: &Query) -> Option<char> {
    let prefix = match condition.match_type {
        MatchType::Equal => false,
        MatchType::Prefix => true,
        _ => return None,
    };
    if field_of(&condition.field) != Field::AppId {
        return None;
    }
    let program = query.app_id.as_deref()?;
    let path = condition.value.blob_as_utf16()?;
    letter_case_mismatch(program, &path, prefix)
}

/// Si un filtro no coincide **solo por las mayúsculas** de la ruta de su programa (D14), la
/// primera letra que lo impide. `None` si coincide, si puede coincidir o si tampoco lo haría con
/// la ruta bien escrita (por ejemplo, porque es para otro puerto).
pub(crate) fn filter_letter_case(conditions: &[Condition], query: &Query) -> Option<char> {
    let letter = conditions
        .iter()
        .find_map(|c| condition_letter_case(c, query))?;
    let fixed = |c: &Condition| match condition_letter_case(c, query) {
        Some(_) => Truth::Yes,
        None => eval_condition(c, query),
    };
    let only_case = eval_filter(conditions, query).truth == Truth::No
        && eval_filter_with(conditions, fixed).truth != Truth::No;
    only_case.then_some(letter)
}

/// Evalúa las condiciones de un filtro: O dentro de cada campo e Y entre campos.
pub fn eval_filter(conditions: &[Condition], query: &Query) -> FilterMatch {
    eval_filter_with(conditions, |c| eval_condition(c, query))
}

/// Como [`eval_filter`], con lo que dé `eval` para cada condición.
fn eval_filter_with(conditions: &[Condition], eval: impl Fn(&Condition) -> Truth) -> FilterMatch {
    // Campos en el orden de su primera condición, con el O de las suyas. El índice evita
    // recorrer la lista por cada condición: un filtro puede traer miles.
    let mut fields: Vec<(&Key, Truth)> = Vec::new();
    let mut index: HashMap<&Key, usize> = HashMap::new();
    for condition in conditions {
        let truth = eval(condition);
        match index.get(&condition.field) {
            Some(&i) => fields[i].1 = fields[i].1.or(truth),
            None => {
                index.insert(&condition.field, fields.len());
                fields.push((&condition.field, truth));
            }
        }
    }
    let truth = fields
        .iter()
        .fold(Truth::Yes, |acc, (_, truth)| acc.and(*truth));
    let unknown_fields = if truth == Truth::Depends {
        fields
            .iter()
            .filter(|(_, t)| *t == Truth::Depends)
            .map(|(k, _)| (*k).clone())
            .collect()
    } else {
        Vec::new()
    };
    FilterMatch {
        truth,
        unknown_fields,
    }
}

/// Un entero de cualquier tipo del modelo, para comparar.
fn as_int(value: &ConditionValue) -> Option<i128> {
    use ConditionValue as V;
    Some(match value {
        V::U8(v) => (*v).into(),
        V::U16(v) => (*v).into(),
        V::U32(v) => (*v).into(),
        V::U64(v) => (*v).into(),
        V::I8(v) => (*v).into(),
        V::I16(v) => (*v).into(),
        V::I32(v) => (*v).into(),
        V::I64(v) => (*v).into(),
        _ => return None,
    })
}

/// Comparaciones de orden (igual, distinto, mayor, menor…). `None` si el tipo de comparación
/// no es de orden.
fn ordered<T: Ord>(q: T, match_type: &MatchType, v: T) -> Option<bool> {
    Some(match match_type {
        MatchType::Equal => q == v,
        MatchType::NotEqual => q != v,
        MatchType::Greater => q > v,
        MatchType::Less => q < v,
        MatchType::GreaterOrEqual => q >= v,
        MatchType::LessOrEqual => q <= v,
        _ => return None,
    })
}

/// `FWP_MATCH_RANGE`: de `low` a `high`, los dos incluidos.
fn in_range<T: Ord>(q: T, low: T, high: T) -> bool {
    low <= q && q <= high
}

fn compare_int(q: u64, match_type: &MatchType, value: &ConditionValue) -> Truth {
    let q_wide = i128::from(q);
    let result = match (match_type, value) {
        (MatchType::Range, ConditionValue::Range { low, high }) => {
            match (as_int(low), as_int(high)) {
                (Some(low), Some(high)) => Some(in_range(q_wide, low, high)),
                _ => None,
            }
        }
        (MatchType::FlagsAllSet | MatchType::FlagsAnySet | MatchType::FlagsNoneSet, v) => as_int(v)
            .and_then(|m| u64::try_from(m).ok())
            .map(|m| match match_type {
                MatchType::FlagsAllSet => q & m == m,
                MatchType::FlagsAnySet => q & m != 0,
                _ => q & m == 0,
            }),
        (MatchType::Range, _) => None,
        (_, v) => as_int(v).and_then(|v| ordered(q_wide, match_type, v)),
    };
    result.map_or(Truth::Depends, Truth::from_bool)
}

/// Una dirección como número, con su versión: `(false, n)` para IPv4 y `(true, n)` para IPv6.
fn addr_number(addr: IpAddr) -> (bool, u128) {
    match addr {
        IpAddr::V4(a) => (false, u32::from(a).into()),
        IpAddr::V6(a) => (true, u128::from(a)),
    }
}

/// Un valor de dirección suelta del modelo: `FWP_UINT32` (IPv4 en orden de host) o
/// `FWP_BYTE_ARRAY16_TYPE` (IPv6).
fn value_addr_number(value: &ConditionValue) -> Option<(bool, u128)> {
    match value {
        ConditionValue::U32(v) => Some((false, (*v).into())),
        ConditionValue::ByteArray16(b) => Some((true, u128::from_be_bytes(*b))),
        _ => None,
    }
}

/// Máscara de red de un prefijo IPv6.
fn v6_mask(prefix_len: u8) -> u128 {
    match prefix_len {
        0 => 0,
        p if p >= 128 => u128::MAX,
        p => u128::MAX << (128 - u32::from(p)),
    }
}

fn compare_addr(q: IpAddr, match_type: &MatchType, value: &ConditionValue) -> Truth {
    let (q_v6, q_num) = addr_number(q);
    let same_net = |net: Option<bool>| match match_type {
        MatchType::Equal => net,
        MatchType::NotEqual => net.map(|b| !b),
        _ => None,
    };
    let result = match value {
        ConditionValue::V4AddrMask { addr, mask } => {
            let net = match q {
                IpAddr::V4(q4) => {
                    let m = u32::from(*mask);
                    Some(u32::from(q4) & m == u32::from(*addr) & m)
                }
                IpAddr::V6(_) => None,
            };
            same_net(net)
        }
        ConditionValue::V6AddrMask { addr, prefix_len } => {
            let net = q_v6.then(|| {
                let m = v6_mask(*prefix_len);
                q_num & m == u128::from(*addr) & m
            });
            same_net(net)
        }
        ConditionValue::Range { low, high } => {
            match (match_type, value_addr_number(low), value_addr_number(high)) {
                (MatchType::Range, Some((lv6, low)), Some((hv6, high)))
                    if lv6 == q_v6 && hv6 == q_v6 =>
                {
                    Some(in_range(q_num, low, high))
                }
                _ => None,
            }
        }
        v => match value_addr_number(v) {
            Some((v6, n)) if v6 == q_v6 => ordered(q_num, match_type, n),
            _ => None,
        },
    };
    result.map_or(Truth::Depends, Truth::from_bool)
}

/// El texto de un valor: un *blob* UTF-16LE (el `ALE_APP_ID`), un texto o un SID.
fn value_text(value: &ConditionValue) -> Option<String> {
    match value {
        ConditionValue::Blob(_) => value.blob_as_utf16(),
        ConditionValue::String(s) | ConditionValue::Sid(s) => Some(s.clone()),
        _ => None,
    }
}

/// Las rutas NT de un *blob* (`ALE_APP_ID`) casan byte a byte con la que escribe el kernel, como
/// dice [`app_id_matches`] (D14). Los demás textos y los SID, sin distinguir las mayúsculas ASCII.
fn compare_text(q: &str, match_type: &MatchType, value: &ConditionValue) -> Truth {
    let Some(v) = value_text(value) else {
        return Truth::Depends;
    };
    let v = match value {
        ConditionValue::Blob(_) => v,
        _ => v.to_ascii_lowercase(),
    };
    match match_type {
        MatchType::Equal | MatchType::EqualCaseInsensitive => app_id_matches(q, &v, false),
        MatchType::NotEqual => app_id_matches(q, &v, false).negate(),
        MatchType::Prefix => app_id_matches(q, &v, true),
        MatchType::NotPrefix => app_id_matches(q, &v, true).negate(),
        _ => Truth::Depends,
    }
}

/// `FWPM_CONDITION_FLAGS`: la consulta solo sabe las flags de loopback. Con `loopback` en
/// `false`, las tres valen 0; con `true`, `IS_LOOPBACK` vale 1 y las de AppContainer no se
/// saben. Las demás flags (reautorización, IPsec…) nunca se saben.
fn eval_flags(loopback: Option<bool>, match_type: &MatchType, value: &ConditionValue) -> Truth {
    let (known, ones) = match loopback {
        Some(false) => (
            flag::IS_LOOPBACK | flag::IS_APPCONTAINER_LOOPBACK | flag::IS_NON_APPCONTAINER_LOOPBACK,
            0,
        ),
        Some(true) => (flag::IS_LOOPBACK, flag::IS_LOOPBACK),
        None => (0, 0),
    };
    let Some(m) = as_int(value).and_then(|m| u64::try_from(m).ok()) else {
        return Truth::Depends;
    };
    let required_known_zero = m & known & !ones != 0;
    let any_known_one = m & known & ones != 0;
    let all_known = m & !known == 0;
    let any_set = if any_known_one {
        Truth::Yes
    } else if all_known {
        Truth::No
    } else {
        Truth::Depends
    };
    match match_type {
        MatchType::FlagsAllSet if required_known_zero => Truth::No,
        MatchType::FlagsAllSet if all_known => Truth::Yes,
        MatchType::FlagsAnySet => any_set,
        MatchType::FlagsNoneSet => any_set.negate(),
        _ => Truth::Depends,
    }
}

/// Mínimo y máximo de un tipo de valor, para saber si un rango lo cubre todo.
fn covers_whole_type(low: &ConditionValue, high: &ConditionValue) -> bool {
    use ConditionValue as V;
    match (low, high) {
        (V::U8(0), V::U8(u8::MAX))
        | (V::U16(0), V::U16(u16::MAX))
        | (V::U32(0), V::U32(u32::MAX))
        | (V::U64(0), V::U64(u64::MAX)) => true,
        (V::ByteArray16(l), V::ByteArray16(h)) => *l == [0; 16] && *h == [u8::MAX; 16],
        _ => false,
    }
}

/// Una condición sobre un dato que la consulta no sabe: `Yes` o `No` si da lo mismo el valor;
/// si no, `Depends`.
fn unknown_value(match_type: &MatchType, value: &ConditionValue) -> Truth {
    let whole = match value {
        ConditionValue::Range { low, high } if *match_type == MatchType::Range => {
            covers_whole_type(low, high)
        }
        ConditionValue::V4AddrMask { mask, .. } => u32::from(*mask) == 0,
        ConditionValue::V6AddrMask { prefix_len, .. } => *prefix_len == 0,
        _ => false,
    };
    match (whole, match_type) {
        (true, MatchType::NotEqual) => Truth::No,
        (true, MatchType::Range | MatchType::Equal) => Truth::Yes,
        _ => Truth::Depends,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::query::NULL_SID;
    use ConditionValue as V;
    use MatchType as M;
    use Truth::{Depends as D, No as N, Yes as Y};

    fn cond(field: rewall_model::Guid, match_type: MatchType, value: ConditionValue) -> Condition {
        Condition {
            field: Key::Guid(field),
            match_type,
            value,
        }
    }

    fn utf16z(text: &str) -> Vec<u8> {
        let mut b: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        b.extend_from_slice(&[0, 0]);
        b
    }

    const CURL: &str = r"\device\harddiskvolume2\windows\system32\curl.exe";

    fn query() -> Query {
        Query {
            app_id: Some(CURL.into()),
            ip_protocol: Some(6),
            remote_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            remote_port: Some(443),
            local_addr: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20))),
            local_port: Some(50_000),
            direction: Some(Direction::Outbound),
            package_sid: Some(NULL_SID.into()),
            loopback: Some(false),
        }
    }

    fn eval(field: rewall_model::Guid, m: MatchType, v: ConditionValue, q: &Query) -> Truth {
        eval_condition(&cond(field, m, v), q)
    }

    fn port(m: MatchType, v: ConditionValue) -> Truth {
        eval(wk::FWPM_CONDITION_IP_REMOTE_PORT, m, v, &query())
    }

    fn range(low: ConditionValue, high: ConditionValue) -> ConditionValue {
        V::Range {
            low: Box::new(low),
            high: Box::new(high),
        }
    }

    #[test]
    fn enteros_igual_distinto_mayor_menor() {
        assert_eq!(port(M::Equal, V::U16(443)), Y);
        assert_eq!(port(M::Equal, V::U16(80)), N);
        assert_eq!(port(M::NotEqual, V::U16(80)), Y);
        assert_eq!(port(M::NotEqual, V::U16(443)), N);
        assert_eq!(port(M::Greater, V::U16(442)), Y);
        assert_eq!(port(M::Greater, V::U16(443)), N);
        assert_eq!(port(M::Less, V::U16(444)), Y);
        assert_eq!(port(M::Less, V::U16(443)), N);
        assert_eq!(port(M::GreaterOrEqual, V::U16(443)), Y);
        assert_eq!(port(M::GreaterOrEqual, V::U16(444)), N);
        assert_eq!(port(M::LessOrEqual, V::U16(443)), Y);
        assert_eq!(port(M::LessOrEqual, V::U16(442)), N);
        // Otro tamaño de entero en el filtro: se compara el número.
        assert_eq!(port(M::Equal, V::U32(443)), Y);
        assert_eq!(port(M::Equal, V::I64(443)), Y);
        let proto = |v| eval(wk::FWPM_CONDITION_IP_PROTOCOL, M::Equal, v, &query());
        assert_eq!(proto(V::U8(6)), Y);
        assert_eq!(proto(V::U8(17)), N);
    }

    #[test]
    fn enteros_rangos() {
        assert_eq!(port(M::Range, range(V::U16(1), V::U16(1023))), Y);
        assert_eq!(port(M::Range, range(V::U16(443), V::U16(443))), Y);
        assert_eq!(port(M::Range, range(V::U16(1024), V::U16(65535))), N);
        // Un rango sin FWP_MATCH_RANGE, o FWP_MATCH_RANGE sin rango, no tiene sentido.
        assert_eq!(port(M::Equal, range(V::U16(1), V::U16(1023))), D);
        assert_eq!(port(M::Range, V::U16(443)), D);
    }

    #[test]
    fn enteros_flags() {
        // 443 = 0b1_1011_1011.
        assert_eq!(port(M::FlagsAllSet, V::U16(0b11)), Y);
        assert_eq!(port(M::FlagsAllSet, V::U16(0b111)), N);
        assert_eq!(port(M::FlagsAnySet, V::U16(0b100)), N);
        assert_eq!(port(M::FlagsAnySet, V::U16(0b101)), Y);
        assert_eq!(port(M::FlagsNoneSet, V::U16(0b100)), Y);
        assert_eq!(port(M::FlagsNoneSet, V::U16(0b1)), N);
    }

    #[test]
    fn comparaciones_sin_sentido_para_el_tipo_dan_depende() {
        assert_eq!(port(M::Prefix, V::U16(4)), D);
        assert_eq!(port(M::EqualCaseInsensitive, V::U16(443)), D);
        assert_eq!(port(M::Unknown("FWP_MATCH_NUEVO".into()), V::U16(443)), D);
        assert_eq!(port(M::Equal, V::String("443".into())), D);
        assert_eq!(port(M::Equal, V::F64(443.0)), D);
        let unknown = V::Unknown {
            data_type: "FWP_TOKEN_INFORMATION_TYPE".into(),
            raw: String::new(),
        };
        assert_eq!(port(M::Equal, unknown), D);
    }

    fn remote(m: MatchType, v: ConditionValue, addr: IpAddr) -> Truth {
        let q = Query {
            remote_addr: Some(addr),
            ..query()
        };
        eval(wk::FWPM_CONDITION_IP_REMOTE_ADDRESS, m, v, &q)
    }

    #[test]
    fn direcciones_ipv4() {
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let n = |a: [u8; 4]| V::U32(u32::from(Ipv4Addr::from(a)));
        assert_eq!(remote(M::Equal, n([192, 0, 2, 10]), a), Y);
        assert_eq!(remote(M::Equal, n([192, 0, 2, 11]), a), N);
        assert_eq!(remote(M::NotEqual, n([192, 0, 2, 11]), a), Y);
        assert_eq!(remote(M::Greater, n([192, 0, 2, 9]), a), Y);
        assert_eq!(remote(M::Less, n([192, 0, 2, 9]), a), N);
        assert_eq!(remote(M::GreaterOrEqual, n([192, 0, 2, 10]), a), Y);
        assert_eq!(remote(M::LessOrEqual, n([192, 0, 2, 9]), a), N);
        assert_eq!(
            remote(M::Range, range(n([192, 0, 2, 0]), n([192, 0, 2, 255])), a),
            Y
        );
        assert_eq!(
            remote(M::Range, range(n([10, 0, 0, 0]), n([10, 255, 255, 255])), a),
            N
        );
        let net = |addr, mask| V::V4AddrMask { addr, mask };
        let mask24 = Ipv4Addr::new(255, 255, 255, 0);
        assert_eq!(
            remote(M::Equal, net(Ipv4Addr::new(192, 0, 2, 0), mask24), a),
            Y
        );
        assert_eq!(
            remote(M::Equal, net(Ipv4Addr::new(198, 51, 100, 0), mask24), a),
            N
        );
        assert_eq!(
            remote(M::NotEqual, net(Ipv4Addr::new(198, 51, 100, 0), mask24), a),
            Y
        );
        // Una red con flags no tiene sentido.
        assert_eq!(
            remote(M::FlagsAnySet, net(Ipv4Addr::new(192, 0, 2, 0), mask24), a),
            D
        );
        // Una IPv6 en el filtro frente a una IPv4 de la consulta: no se compara.
        assert_eq!(remote(M::Equal, V::ByteArray16([0; 16]), a), D);
    }

    #[test]
    fn direcciones_ipv6() {
        let addr: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let a = IpAddr::V6(addr);
        let b = |s: &str| V::ByteArray16(s.parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(remote(M::Equal, b("2001:db8::10"), a), Y);
        assert_eq!(remote(M::Equal, b("2001:db8::11"), a), N);
        assert_eq!(remote(M::NotEqual, b("2001:db8::11"), a), Y);
        assert_eq!(remote(M::Greater, b("2001:db8::f"), a), Y);
        assert_eq!(remote(M::Less, b("2001:db8::f"), a), N);
        assert_eq!(
            remote(M::Range, range(b("2001:db8::"), b("2001:db8::ff")), a),
            Y
        );
        assert_eq!(remote(M::Range, range(b("fe80::"), b("fe80::ff")), a), N);
        let net = |s: &str, prefix_len| V::V6AddrMask {
            addr: s.parse().unwrap(),
            prefix_len,
        };
        assert_eq!(remote(M::Equal, net("2001:db8::", 32), a), Y);
        assert_eq!(remote(M::Equal, net("fe80::", 10), a), N);
        assert_eq!(remote(M::NotEqual, net("fe80::", 10), a), Y);
        assert_eq!(remote(M::Equal, net("2001:db8::10", 128), a), Y);
        // Una IPv4 del filtro frente a una IPv6 de la consulta: no se compara.
        assert_eq!(remote(M::Equal, V::U32(1), a), D);
    }

    #[test]
    fn app_id_sin_distinguir_mayusculas_y_prefijos() {
        let q = Query {
            app_id: Some(r"\Device\HarddiskVolume2\Windows\System32\CURL.EXE".into()),
            ..query()
        };
        let app = |m, path: &str| eval(wk::FWPM_CONDITION_ALE_APP_ID, m, V::Blob(utf16z(path)), &q);
        assert_eq!(app(M::Equal, CURL), Y);
        assert_eq!(app(M::EqualCaseInsensitive, CURL), Y);
        assert_eq!(app(M::Equal, r"\device\harddiskvolume2\x\java.exe"), N);
        assert_eq!(app(M::NotEqual, r"\device\harddiskvolume2\x\java.exe"), Y);
        assert_eq!(app(M::NotEqual, CURL), N);
        assert_eq!(app(M::Prefix, r"\device\harddiskvolume2\windows\"), Y);
        assert_eq!(app(M::Prefix, r"\device\harddiskvolume3\"), N);
        assert_eq!(app(M::NotPrefix, r"\device\harddiskvolume3\"), Y);
        assert_eq!(app(M::NotPrefix, r"\device\harddiskvolume2\"), N);
        // Mayor o menor en un texto no tiene sentido.
        assert_eq!(app(M::Greater, CURL), D);
        // También como texto de WFP (FWP_UNICODE_STRING_TYPE).
        let text = eval(
            wk::FWPM_CONDITION_ALE_APP_ID,
            M::Equal,
            V::String(CURL.to_uppercase()),
            &q,
        );
        assert_eq!(text, Y);
    }

    #[test]
    fn regresion_app_id_con_letras_que_no_son_ascii() {
        // Auditoría de la fase 1, X-e45e7450ad, con lo comprobado en Windows 11 (test de
        // administrador `el_app_id_del_kernel_pliega_las_letras_con_su_propia_tabla`):
        // `FwpmGetAppIdFromFileName0` deja la `Ñ` y el kernel la escribe `ñ`; el signo Kelvin
        // (U+212A) se queda en los dos, aunque su minúscula Unicode sea `k`. WFP compara el
        // filtro con el appId byte a byte (D14, test de administrador
        // `wfp_compara_el_app_id_del_filtro_byte_a_byte`).
        let app = |q: &str, m, path: &str| {
            let q = Query {
                app_id: Some(q.into()),
                ..query()
            };
            eval(wk::FWPM_CONDITION_ALE_APP_ID, m, V::Blob(utf16z(path)), &q)
        };
        let fwpm = r"\device\harddiskvolume2\carpeta Ñandú\x.exe";
        let kernel = r"\device\harddiskvolume2\carpeta ñandú\x.exe";
        let other = r"\device\harddiskvolume2\carpeta ñandú\y.exe";
        // Iguales, sin letras que Windows pueda escribir de otra forma: sí.
        assert_eq!(app(kernel, M::Equal, kernel), Y);
        assert_eq!(app(kernel, M::NotEqual, kernel), N);
        // La `Ñ` del filtro frente a la `ñ` del kernel, o una consulta con la `Ñ` (la de
        // `dos_to_nt_path`, que el kernel escribe `ñ`): solo casa el filtro con la `ñ`.
        assert_eq!(app(kernel, M::Equal, fwpm), N);
        assert_eq!(app(fwpm, M::Equal, fwpm), N);
        assert_eq!(app(fwpm, M::Equal, kernel), Y);
        assert_eq!(app(kernel, M::NotEqual, fwpm), Y);
        assert_eq!(
            app(kernel, M::Prefix, r"\device\harddiskvolume2\carpeta Ñandú\"),
            N
        );
        assert_eq!(
            app(kernel, M::Prefix, r"\device\harddiskvolume2\carpeta ñandú\"),
            Y
        );
        // Otro programa no casa ni plegando la `Ñ`.
        assert_eq!(app(other, M::Equal, fwpm), N);
        assert_eq!(app(other, M::NotEqual, fwpm), Y);
        // El signo Kelvin no es la `k`: para Windows y para NTFS es otra ruta.
        let keepass = r"\device\harddiskvolume2\program files\keepass\keepass.exe";
        let kelvin = "\\device\\harddiskvolume2\\program files\\\u{212a}eepass\\keepass.exe";
        assert_eq!(app(kelvin, M::Equal, keepass), N);
        assert_eq!(app(keepass, M::Equal, kelvin), N);
        assert_eq!(app(kelvin, M::NotEqual, keepass), Y);
        assert_eq!(
            app(
                kelvin,
                M::Prefix,
                r"\device\harddiskvolume2\program files\keepass\"
            ),
            N
        );
        assert_eq!(app(kelvin, M::Equal, kelvin), Y);
    }

    #[test]
    fn app_id_byte_a_byte_y_letras_sin_comprobar() {
        let app = |q: &str, m, path: &str| {
            let q = Query {
                app_id: Some(q.into()),
                ..query()
            };
            eval(wk::FWPM_CONDITION_ALE_APP_ID, m, V::Blob(utf16z(path)), &q)
        };
        // Un filtro con mayúsculas ASCII no casa: el kernel siempre escribe minúsculas.
        assert_eq!(app(CURL, M::Equal, &CURL.to_ascii_uppercase()), N);
        assert_eq!(app(CURL, M::NotEqual, &CURL.to_ascii_uppercase()), Y);
        // Cirílico, griego y latín extendido: se sabe cómo los escribe el kernel.
        let q = r"\device\harddiskvolume2\Иван Ωμέγα Łódź\x.exe";
        let kernel = r"\device\harddiskvolume2\иван ωμέγα łódź\x.exe";
        assert_eq!(app(q, M::Equal, kernel), Y);
        assert_eq!(app(q, M::Equal, q), N);
        // El Ohm (U+2126) no está en los alfabetos comprobados: con cualquiera de sus dos formas,
        // depende; con otra letra, no.
        let ohm = "\\device\\\u{2126}\\x.exe";
        assert_eq!(app(ohm, M::Equal, ohm), D);
        assert_eq!(app(ohm, M::Equal, "\\device\\\u{3c9}\\x.exe"), D);
        assert_eq!(app(ohm, M::Equal, r"\device\o\x.exe"), N);
        // Un filtro más largo que la ruta, o un prefijo que se corta, no casan.
        assert_eq!(app(r"\device\a", M::Prefix, r"\device\ab"), N);
        assert_eq!(app(r"\device\ab", M::Equal, r"\device\a"), N);
    }

    #[test]
    fn sid_del_paquete() {
        let pkg = |m, sid: &str, q: &Query| {
            eval(wk::FWPM_CONDITION_ALE_PACKAGE_ID, m, V::Sid(sid.into()), q)
        };
        let desktop = query();
        assert_eq!(pkg(M::NotEqual, NULL_SID, &desktop), N);
        assert_eq!(pkg(M::Equal, NULL_SID, &desktop), Y);
        let store = Query {
            package_sid: Some("S-1-15-2-1".into()),
            ..query()
        };
        assert_eq!(pkg(M::NotEqual, NULL_SID, &store), Y);
        assert_eq!(pkg(M::Equal, "s-1-15-2-1", &store), Y);
        let unknown = Query {
            package_sid: None,
            ..query()
        };
        assert_eq!(pkg(M::NotEqual, NULL_SID, &unknown), D);
    }

    #[test]
    fn flags_de_loopback() {
        let flags = |m, mask: u32, loopback| {
            let q = Query {
                loopback,
                ..query()
            };
            eval(wk::FWPM_CONDITION_FLAGS, m, V::U32(mask), &q)
        };
        let any_loop = 0x0040_0001; // IS_LOOPBACK | IS_APPCONTAINER_LOOPBACK (amwall)
        let reauth = 0x4; // IS_REAUTHORIZE: la consulta no lo sabe nunca
        // No es loopback: las flags de loopback valen 0.
        assert_eq!(flags(M::FlagsAnySet, any_loop, Some(false)), N);
        assert_eq!(flags(M::FlagsAllSet, 0x1, Some(false)), N);
        assert_eq!(flags(M::FlagsNoneSet, any_loop, Some(false)), Y);
        // Es loopback: IS_LOOPBACK vale 1; las de AppContainer no se saben.
        assert_eq!(flags(M::FlagsAnySet, any_loop, Some(true)), Y);
        assert_eq!(flags(M::FlagsAllSet, 0x1, Some(true)), Y);
        assert_eq!(flags(M::FlagsAllSet, any_loop, Some(true)), D);
        assert_eq!(flags(M::FlagsNoneSet, 0x1, Some(true)), N);
        // Otras flags: depende.
        assert_eq!(flags(M::FlagsAllSet, reauth, Some(false)), D);
        assert_eq!(flags(M::FlagsAnySet, reauth, Some(false)), D);
        assert_eq!(flags(M::FlagsNoneSet, reauth, Some(false)), D);
        assert_eq!(flags(M::FlagsAllSet, 0x1 | reauth, Some(false)), N);
        // Sin saber si es loopback, todo depende.
        assert_eq!(flags(M::FlagsAnySet, any_loop, None), D);
        // Igual sobre flags: nunca se saben todas.
        assert_eq!(flags(M::Equal, 0, Some(false)), D);
    }

    #[test]
    fn direccion_del_trafico() {
        let dir = |v: u32, d| {
            let q = Query {
                direction: d,
                ..query()
            };
            eval(wk::FWPM_CONDITION_DIRECTION, M::Equal, V::U32(v), &q)
        };
        assert_eq!(dir(0, Some(Direction::Outbound)), Y);
        assert_eq!(dir(1, Some(Direction::Outbound)), N);
        assert_eq!(dir(1, Some(Direction::Inbound)), Y);
        assert_eq!(dir(0, Some(Direction::Forward)), D);
        assert_eq!(dir(0, None), D);
    }

    #[test]
    fn dato_desconocido_depende_salvo_que_de_igual() {
        let q = Query {
            remote_addr: None,
            remote_port: None,
            ..query()
        };
        let addr = |m, v| eval(wk::FWPM_CONDITION_IP_REMOTE_ADDRESS, m, v, &q);
        let port = |m, v| eval(wk::FWPM_CONDITION_IP_REMOTE_PORT, m, v, &q);
        assert_eq!(addr(M::Equal, V::U32(1)), D);
        assert_eq!(port(M::Equal, V::U16(443)), D);
        assert_eq!(port(M::Range, range(V::U16(1), V::U16(65535))), D);
        // Cubren todos los valores posibles.
        assert_eq!(port(M::Range, range(V::U16(0), V::U16(u16::MAX))), Y);
        assert_eq!(addr(M::Range, range(V::U32(0), V::U32(u32::MAX))), Y);
        assert_eq!(
            addr(
                M::Range,
                range(V::ByteArray16([0; 16]), V::ByteArray16([0xff; 16]))
            ),
            Y
        );
        let any4 = V::V4AddrMask {
            addr: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
        };
        assert_eq!(addr(M::Equal, any4.clone()), Y);
        assert_eq!(addr(M::NotEqual, any4), N);
        let any6 = V::V6AddrMask {
            addr: Ipv6Addr::UNSPECIFIED,
            prefix_len: 0,
        };
        assert_eq!(addr(M::Equal, any6), Y);
        // Un campo que la fase 1 no evalúa: depende aunque la consulta lo supiera todo.
        let user = cond(
            wk::FWPM_CONDITION_ALE_USER_ID,
            M::Equal,
            V::SecurityDescriptor("D:(A;;CC;;;WD)".into()),
        );
        assert_eq!(eval_condition(&user, &query()), D);
    }

    #[test]
    fn mismo_campo_o_campos_distintos_y() {
        let q = query();
        let tcp = cond(wk::FWPM_CONDITION_IP_PROTOCOL, M::Equal, V::U8(6));
        let udp = cond(wk::FWPM_CONDITION_IP_PROTOCOL, M::Equal, V::U8(17));
        let p443 = cond(wk::FWPM_CONDITION_IP_REMOTE_PORT, M::Equal, V::U16(443));
        let p80 = cond(wk::FWPM_CONDITION_IP_REMOTE_PORT, M::Equal, V::U16(80));
        let user = cond(
            wk::FWPM_CONDITION_ALE_USER_ID,
            M::Equal,
            V::SecurityDescriptor("D:(A;;CC;;;WD)".into()),
        );
        let truth = |c: &[Condition]| eval_filter(c, &q).truth;
        // Sin condiciones: coincide con todo.
        assert_eq!(truth(&[]), Y);
        // Mismo campo: O.
        assert_eq!(truth(&[udp.clone(), tcp.clone()]), Y);
        assert_eq!(truth(&[udp.clone(), udp.clone()]), N);
        assert_eq!(truth(&[p80.clone(), p443.clone()]), Y);
        // Campos distintos: Y.
        assert_eq!(truth(&[tcp.clone(), p443.clone()]), Y);
        assert_eq!(truth(&[tcp.clone(), p80.clone()]), N);
        assert_eq!(truth(&[udp.clone(), p443.clone()]), N);
        // Los dos a la vez: (TCP o UDP) y (80 o 443).
        assert_eq!(
            truth(&[udp.clone(), p80.clone(), tcp.clone(), p443.clone()]),
            Y
        );
        // Tres valores: un No gana a un Depende en el Y; un Sí gana a un Depende en el O.
        assert_eq!(truth(&[udp, user.clone()]), N);
        assert_eq!(truth(&[tcp.clone(), user.clone()]), D);
        let any_port = cond(
            wk::FWPM_CONDITION_IP_REMOTE_PORT,
            M::Range,
            range(V::U16(0), V::U16(u16::MAX)),
        );
        let unknown_port = Query {
            remote_port: None,
            ..query()
        };
        let m = eval_filter(&[p80.clone(), any_port], &unknown_port);
        assert_eq!(m.truth, Y);
        let m = eval_filter(&[tcp, p80, user], &unknown_port);
        assert_eq!(m.truth, D);
        assert_eq!(
            m.unknown_fields,
            [
                Key::Guid(wk::FWPM_CONDITION_IP_REMOTE_PORT),
                Key::Guid(wk::FWPM_CONDITION_ALE_USER_ID)
            ]
        );
    }

    #[test]
    fn campo_sin_guid_conocido_depende() {
        let c = Condition {
            field: Key::Unknown("FWPM_CONDITION_DEL_FUTURO".into()),
            match_type: M::Equal,
            value: V::U8(1),
        };
        assert_eq!(eval_condition(&c, &query()), D);
        assert_eq!(eval_field([&c, &c], &query()), D);
        assert_eq!(eval_field(std::iter::empty(), &query()), N);
    }

    #[test]
    fn un_filtro_con_miles_de_condiciones_no_dispara_el_tiempo() {
        // Revisión de seguridad: agrupar las condiciones por campo no puede ser cuadrático.
        let conditions: Vec<Condition> = (0..50_000)
            .map(|i| Condition {
                field: Key::Unknown(format!("FWPM_CONDITION_FALSO_{i}")),
                match_type: M::Equal,
                value: V::U8(1),
            })
            .collect();
        let start = std::time::Instant::now();
        let m = eval_filter(&conditions, &query());
        let elapsed = start.elapsed();
        assert!(elapsed < std::time::Duration::from_secs(2), "{elapsed:?}");
        assert_eq!(m.truth, D);
        assert_eq!(m.unknown_fields.len(), 50_000);
    }
}
