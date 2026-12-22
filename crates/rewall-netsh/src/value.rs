//! Valores de las condiciones (`FWP_CONDITION_VALUE0`) tal como los escribe netsh.
//!
//! ```xml
//! <conditionValue>
//!   <type>FWP_BYTE_BLOB_TYPE</type>
//!   <byteBlob><data>5c00…0000</data><asString>\device\…\curl.exe</asString></byteBlob>
//! </conditionValue>
//! ```
//!
//! Lo que netsh escribe de forma distinta a la API:
//! - Un `FWP_UINT32` que es una dirección IPv4 sale como `192.168.1.0`; se guarda como el
//!   número en orden de host (`0xC0A80100`), igual que lo da la API.
//! - Un `FWP_BYTE_ARRAY16_TYPE` sale como dirección IPv6 (`ff02::1:3`).
//! - Un *blob* trae los bytes en hexadecimal (`<data>`) y un intento de texto (`<asString>`),
//!   que no se usa: el texto se saca de los bytes.
//!
//! Un tipo que el modelo no conoce, o un valor que no se puede interpretar, queda en
//! [`ConditionValue::Unknown`] con su texto: nunca hace fallar la lectura.

use std::net::{Ipv4Addr, Ipv6Addr};

use rewall_model::ConditionValue;
use roxmltree::Node;

use crate::NetshError;
use crate::node::{
    Ctx, child, data_node, optional_text, parse_uint, parse_uint_as, required_text, text,
};

/// Lee un `<conditionValue>` (o un `<valueLow>`/`<valueHigh>` de un rango).
pub(crate) fn read_value(node: Node<'_, '_>, ctx: Ctx<'_>) -> Result<ConditionValue, NetshError> {
    read_value_at(node, ctx, true)
}

fn read_value_at(
    node: Node<'_, '_>,
    ctx: Ctx<'_>,
    allow_range: bool,
) -> Result<ConditionValue, NetshError> {
    use ConditionValue as V;

    let data_type = required_text(node, "type", ctx)?;
    let data = data_node(node);
    let raw = data.map_or("", text);
    let value = match data_type {
        "FWP_EMPTY" => Some(V::Empty),
        "FWP_UINT8" => parse_uint_as(raw).map(V::U8),
        "FWP_UINT16" => parse_uint_as(raw).map(V::U16),
        "FWP_UINT32" => parse_u32_or_ipv4(raw).map(V::U32),
        "FWP_UINT64" => parse_uint(raw).map(V::U64),
        "FWP_INT8" => raw.parse().ok().map(V::I8),
        "FWP_INT16" => raw.parse().ok().map(V::I16),
        "FWP_INT32" => raw.parse().ok().map(V::I32),
        "FWP_INT64" => raw.parse().ok().map(V::I64),
        "FWP_FLOAT" => raw.parse().ok().map(V::F32),
        "FWP_DOUBLE" => raw.parse().ok().map(V::F64),
        "FWP_BYTE_ARRAY16_TYPE" => byte_array16(raw).map(V::ByteArray16),
        "FWP_BYTE_ARRAY6_TYPE" => byte_array6(raw).map(V::ByteArray6),
        "FWP_BYTE_BLOB_TYPE" => data
            .and_then(|d| child(d, "data"))
            .and_then(|d| hex_bytes(text(d)))
            .map(V::Blob),
        "FWP_SID" => non_empty(raw).map(|s| V::Sid(s.to_owned())),
        "FWP_SECURITY_DESCRIPTOR_TYPE" => {
            non_empty(raw).map(|s| V::SecurityDescriptor(s.to_owned()))
        }
        // El texto tal cual, con sus espacios.
        "FWP_UNICODE_STRING_TYPE" => data.map(|d| V::String(d.text().unwrap_or("").to_owned())),
        "FWP_V4_ADDR_MASK" => data.and_then(v4_addr_mask),
        "FWP_V6_ADDR_MASK" => data.and_then(v6_addr_mask),
        // Un rango dentro de otro no existe en WFP: se queda en desconocido.
        "FWP_RANGE_TYPE" if allow_range => match data {
            Some(d) => range(d, ctx)?,
            None => None,
        },
        _ => None,
    };
    Ok(value.unwrap_or_else(|| V::Unknown {
        data_type: data_type.to_owned(),
        raw: data.map(all_text).unwrap_or_default(),
    }))
}

fn range(data: Node<'_, '_>, ctx: Ctx<'_>) -> Result<Option<ConditionValue>, NetshError> {
    let (Some(low), Some(high)) = (child(data, "valueLow"), child(data, "valueHigh")) else {
        return Ok(None);
    };
    Ok(Some(ConditionValue::Range {
        low: Box::new(read_value_at(low, ctx, false)?),
        high: Box::new(read_value_at(high, ctx, false)?),
    }))
}

fn v4_addr_mask(data: Node<'_, '_>) -> Option<ConditionValue> {
    Some(ConditionValue::V4AddrMask {
        addr: optional_text(data, "addr")?.parse().ok()?,
        mask: optional_text(data, "mask")?.parse().ok()?,
    })
}

fn v6_addr_mask(data: Node<'_, '_>) -> Option<ConditionValue> {
    let prefix_len: u8 = parse_uint_as(optional_text(data, "prefixLength")?)?;
    if prefix_len > 128 {
        return None;
    }
    Some(ConditionValue::V6AddrMask {
        addr: optional_text(data, "addr")?.parse().ok()?,
        prefix_len,
    })
}

/// Un `FWP_UINT32`: número o dirección IPv4 (en orden de host, como la API).
fn parse_u32_or_ipv4(raw: &str) -> Option<u32> {
    if raw.contains('.') {
        raw.parse::<Ipv4Addr>().ok().map(u32::from)
    } else {
        parse_uint_as(raw)
    }
}

/// Una dirección IPv6 (como lo escribe netsh) o 16 bytes en hexadecimal.
fn byte_array16(raw: &str) -> Option<[u8; 16]> {
    match raw.parse::<Ipv6Addr>() {
        Ok(addr) => Some(addr.octets()),
        Err(_) => hex_bytes(&strip_separators(raw))?.try_into().ok(),
    }
}

/// Una dirección MAC (`00-11-22-33-44-55`, con `-`, `:` o sin separadores).
fn byte_array6(raw: &str) -> Option<[u8; 6]> {
    hex_bytes(&strip_separators(raw))?.try_into().ok()
}

fn strip_separators(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '-' | ':' | ' '))
        .collect()
}

/// Bytes en hexadecimal (`5c006400…`), sin hacer caso de los espacios y saltos de línea.
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[hi, lo]| Some((hex_digit(hi)? << 4) | hex_digit(lo)?))
        .collect()
}

fn hex_digit(b: u8) -> Option<u8> {
    char::from(b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

fn non_empty(text: &str) -> Option<&str> {
    (!text.is_empty()).then_some(text)
}

/// Todo el texto de un elemento y sus hijos, separado por espacios (para `Unknown`).
fn all_text(node: Node<'_, '_>) -> String {
    node.descendants()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Place;

    /// Lee `<conditionValue>` a partir de su contenido.
    fn value(inner: &str) -> ConditionValue {
        let xml = format!("<conditionValue>{inner}</conditionValue>");
        let doc = roxmltree::Document::parse(&xml).unwrap();
        read_value(doc.root_element(), &|| Place::Provider { line: 1 }).unwrap()
    }

    fn typed(data_type: &str, element: &str, text: &str) -> ConditionValue {
        value(&format!(
            "<type>{data_type}</type><{element}>{text}</{element}>"
        ))
    }

    fn unknown(data_type: &str, raw: &str) -> ConditionValue {
        ConditionValue::Unknown {
            data_type: data_type.to_owned(),
            raw: raw.to_owned(),
        }
    }

    #[test]
    fn empty_and_unsigned() {
        assert_eq!(value("<type>FWP_EMPTY</type>"), ConditionValue::Empty);
        assert_eq!(typed("FWP_UINT8", "uint8", "6"), ConditionValue::U8(6));
        assert_eq!(
            typed("FWP_UINT16", "uint16", "443"),
            ConditionValue::U16(443)
        );
        assert_eq!(
            typed("FWP_UINT32", "uint32", "4194305"),
            ConditionValue::U32(4_194_305)
        );
        assert_eq!(
            typed("FWP_UINT64", "uint64", "18446744073709551615"),
            ConditionValue::U64(u64::MAX)
        );
    }

    #[test]
    fn uint32_written_as_ipv4() {
        assert_eq!(
            typed("FWP_UINT32", "uint32", "192.168.1.0"),
            ConditionValue::U32(0xC0A8_0100)
        );
        assert_eq!(
            typed("FWP_UINT32", "uint32", "255.255.255.255"),
            ConditionValue::U32(u32::MAX)
        );
    }

    #[test]
    fn signed_and_float() {
        assert_eq!(typed("FWP_INT8", "int8", "-5"), ConditionValue::I8(-5));
        assert_eq!(
            typed("FWP_INT16", "int16", "-300"),
            ConditionValue::I16(-300)
        );
        assert_eq!(
            typed("FWP_INT32", "int32", "-70000"),
            ConditionValue::I32(-70000)
        );
        assert_eq!(typed("FWP_INT64", "int64", "-1"), ConditionValue::I64(-1));
        assert_eq!(
            typed("FWP_FLOAT", "float32", "1.5"),
            ConditionValue::F32(1.5)
        );
        assert_eq!(
            typed("FWP_DOUBLE", "double64", "-2.25"),
            ConditionValue::F64(-2.25)
        );
    }

    #[test]
    fn app_id_blob() {
        // La ruta NT de curl.exe en UTF-16LE con su cero final, como en el fixture.
        let path = r"\device\harddiskvolume2\windows\system32\curl.exe";
        let hex: String = path
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .map(|b| format!("{b:02x}"))
            .collect();
        let v = value(&format!(
            "<type>FWP_BYTE_BLOB_TYPE</type><byteBlob><data>{hex}</data>\
             <asString>no se usa</asString></byteBlob>"
        ));
        assert_eq!(v.blob_as_utf16().as_deref(), Some(path));
        // Vacío y con espacios entre los bytes.
        assert_eq!(
            value("<type>FWP_BYTE_BLOB_TYPE</type><byteBlob><data/><asString/></byteBlob>"),
            ConditionValue::Blob(Vec::new())
        );
        assert_eq!(
            value("<type>FWP_BYTE_BLOB_TYPE</type><byteBlob><data>0a FF\r\n10</data></byteBlob>"),
            ConditionValue::Blob(vec![0x0a, 0xff, 0x10])
        );
    }

    #[test]
    fn byte_arrays() {
        let mut expected = [0u8; 16];
        expected[0] = 0xff;
        expected[1] = 0x02;
        expected[13] = 0x01;
        expected[15] = 0x03;
        assert_eq!(
            typed("FWP_BYTE_ARRAY16_TYPE", "byteArray16", "ff02::1:3"),
            ConditionValue::ByteArray16(expected)
        );
        assert_eq!(
            typed(
                "FWP_BYTE_ARRAY16_TYPE",
                "byteArray16",
                "ff020000000000000000000000010003"
            ),
            ConditionValue::ByteArray16(expected)
        );
        assert_eq!(
            typed("FWP_BYTE_ARRAY6_TYPE", "byteArray6", "00-1A-2b-3c-4d-5e"),
            ConditionValue::ByteArray6([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])
        );
    }

    #[test]
    fn sid_sd_and_string() {
        assert_eq!(
            typed("FWP_SID", "sid", "S-1-0-0"),
            ConditionValue::Sid("S-1-0-0".into())
        );
        let sddl =
            "O:SYG:SYD:(A;;CCRC;;;S-1-5-80-3055155277-3816794035-3994065555-2874236192-2193176987)";
        assert_eq!(
            typed("FWP_SECURITY_DESCRIPTOR_TYPE", "sd", sddl),
            ConditionValue::SecurityDescriptor(sddl.into())
        );
        assert_eq!(
            typed("FWP_UNICODE_STRING_TYPE", "unicodeString", " con espacios "),
            ConditionValue::String(" con espacios ".into())
        );
    }

    #[test]
    fn address_masks() {
        assert_eq!(
            value(
                "<type>FWP_V4_ADDR_MASK</type><v4AddrMask><addr>192.0.2.0</addr>\
                 <mask>255.255.255.0</mask></v4AddrMask>"
            ),
            ConditionValue::V4AddrMask {
                addr: Ipv4Addr::new(192, 0, 2, 0),
                mask: Ipv4Addr::new(255, 255, 255, 0),
            }
        );
        assert_eq!(
            value(
                "<type>FWP_V6_ADDR_MASK</type><v6AddrMask><addr>fe80::</addr>\
                 <prefixLength>64</prefixLength></v6AddrMask>"
            ),
            ConditionValue::V6AddrMask {
                addr: "fe80::".parse().unwrap(),
                prefix_len: 64,
            }
        );
        // Prefijo imposible: desconocido, con todo su texto.
        assert_eq!(
            value(
                "<type>FWP_V6_ADDR_MASK</type><v6AddrMask><addr>::</addr>\
                 <prefixLength>129</prefixLength></v6AddrMask>"
            ),
            unknown("FWP_V6_ADDR_MASK", ":: 129")
        );
    }

    #[test]
    fn ranges() {
        assert_eq!(
            value(
                "<type>FWP_RANGE_TYPE</type><rangeValue>\
                 <valueLow><type>FWP_UINT16</type><uint16>0</uint16></valueLow>\
                 <valueHigh><type>FWP_UINT16</type><uint16>3</uint16></valueHigh>\
                 </rangeValue>"
            ),
            ConditionValue::Range {
                low: Box::new(ConditionValue::U16(0)),
                high: Box::new(ConditionValue::U16(3)),
            }
        );
        assert_eq!(
            value(
                "<type>FWP_RANGE_TYPE</type><rangeValue>\
                 <valueLow><type>FWP_UINT32</type><uint32>0.0.0.0</uint32></valueLow>\
                 <valueHigh><type>FWP_UINT32</type><uint32>255.255.255.255</uint32></valueHigh>\
                 </rangeValue>"
            ),
            ConditionValue::Range {
                low: Box::new(ConditionValue::U32(0)),
                high: Box::new(ConditionValue::U32(u32::MAX)),
            }
        );
        let ipv6 = value(
            "<type>FWP_RANGE_TYPE</type><rangeValue>\
             <valueLow><type>FWP_BYTE_ARRAY16_TYPE</type><byteArray16>::</byteArray16></valueLow>\
             <valueHigh><type>FWP_BYTE_ARRAY16_TYPE</type>\
             <byteArray16>ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff</byteArray16></valueHigh>\
             </rangeValue>",
        );
        assert_eq!(
            ipv6,
            ConditionValue::Range {
                low: Box::new(ConditionValue::ByteArray16([0; 16])),
                high: Box::new(ConditionValue::ByteArray16([0xff; 16])),
            }
        );
    }

    #[test]
    fn nested_range_is_unknown() {
        let v = value(
            "<type>FWP_RANGE_TYPE</type><rangeValue>\
             <valueLow><type>FWP_RANGE_TYPE</type><rangeValue/></valueLow>\
             <valueHigh><type>FWP_UINT8</type><uint8>1</uint8></valueHigh>\
             </rangeValue>",
        );
        let ConditionValue::Range { low, high } = v else {
            panic!("esperaba un rango: {v:?}");
        };
        assert_eq!(*low, unknown("FWP_RANGE_TYPE", ""));
        assert_eq!(*high, ConditionValue::U8(1));
    }

    #[test]
    fn unknown_types_and_bad_values_do_not_fail() {
        assert_eq!(
            value(
                "<type>FWP_TOKEN_INFORMATION_TYPE</type><tokenInformation>\
                 <sids>S-1-1-0</sids><restrictedSids/></tokenInformation>"
            ),
            unknown("FWP_TOKEN_INFORMATION_TYPE", "S-1-1-0")
        );
        assert_eq!(
            typed("FWP_TIPO_DEL_FUTURO", "nuevo", "abc"),
            unknown("FWP_TIPO_DEL_FUTURO", "abc")
        );
        assert_eq!(
            typed("FWP_UINT8", "uint8", "300"),
            unknown("FWP_UINT8", "300")
        );
        assert_eq!(
            typed("FWP_UINT16", "uint16", "x"),
            unknown("FWP_UINT16", "x")
        );
        assert_eq!(
            typed("FWP_UINT32", "uint32", "300.1.1.1"),
            unknown("FWP_UINT32", "300.1.1.1")
        );
        assert_eq!(
            value("<type>FWP_BYTE_BLOB_TYPE</type><byteBlob><data>abc</data></byteBlob>"),
            unknown("FWP_BYTE_BLOB_TYPE", "abc")
        );
        assert_eq!(value("<type>FWP_SID</type><sid/>"), unknown("FWP_SID", ""));
        assert_eq!(
            typed("FWP_BYTE_ARRAY6_TYPE", "byteArray6", "00-11"),
            unknown("FWP_BYTE_ARRAY6_TYPE", "00-11")
        );
    }

    #[test]
    fn missing_type_is_an_error_with_context() {
        let doc = roxmltree::Document::parse("<conditionValue><uint8>1</uint8></conditionValue>")
            .unwrap();
        let err = read_value(doc.root_element(), &|| Place::Filter {
            id: Some(7),
            line: 3,
        })
        .unwrap_err();
        assert_eq!(err.to_string(), "filtro 7 (línea 3): falta <type>");
    }
}
