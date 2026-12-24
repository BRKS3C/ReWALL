//! Condiciones de un filtro (`FWPM_FILTER_CONDITION0`): campo, comparación y valor.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::Key;

/// Una condición. En un filtro, las del mismo campo se combinan con O y las de campos
/// distintos con Y (documentación de `FWPM_FILTER0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Condition {
    /// Campo (`FWPM_CONDITION_ALE_APP_ID`…). Un campo desconocido queda en `Key::Unknown`.
    pub field: Key,
    pub match_type: MatchType,
    pub value: ConditionValue,
}

/// Tipo de comparación (`FWP_MATCH_TYPE`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MatchType {
    Equal,
    Greater,
    Less,
    GreaterOrEqual,
    LessOrEqual,
    Range,
    FlagsAllSet,
    FlagsAnySet,
    FlagsNoneSet,
    EqualCaseInsensitive,
    NotEqual,
    Prefix,
    NotPrefix,
    /// Un valor que no está en la tabla, tal como llegó (nombre o número).
    Unknown(String),
}

/// En el orden de `FWP_MATCH_TYPE`: la posición es el valor numérico.
const MATCH_TYPES: &[(MatchType, &str)] = &[
    (MatchType::Equal, "FWP_MATCH_EQUAL"),
    (MatchType::Greater, "FWP_MATCH_GREATER"),
    (MatchType::Less, "FWP_MATCH_LESS"),
    (MatchType::GreaterOrEqual, "FWP_MATCH_GREATER_OR_EQUAL"),
    (MatchType::LessOrEqual, "FWP_MATCH_LESS_OR_EQUAL"),
    (MatchType::Range, "FWP_MATCH_RANGE"),
    (MatchType::FlagsAllSet, "FWP_MATCH_FLAGS_ALL_SET"),
    (MatchType::FlagsAnySet, "FWP_MATCH_FLAGS_ANY_SET"),
    (MatchType::FlagsNoneSet, "FWP_MATCH_FLAGS_NONE_SET"),
    (
        MatchType::EqualCaseInsensitive,
        "FWP_MATCH_EQUAL_CASE_INSENSITIVE",
    ),
    (MatchType::NotEqual, "FWP_MATCH_NOT_EQUAL"),
    (MatchType::Prefix, "FWP_MATCH_PREFIX"),
    (MatchType::NotPrefix, "FWP_MATCH_NOT_PREFIX"),
];

impl MatchType {
    /// Del valor numérico de la API.
    pub fn from_raw(value: u32) -> Self {
        usize::try_from(value)
            .ok()
            .and_then(|i| MATCH_TYPES.get(i))
            .map_or_else(|| Self::Unknown(value.to_string()), |(m, _)| m.clone())
    }

    /// Del nombre que escribe `netsh wfp` (`FWP_MATCH_EQUAL`).
    pub fn from_name(name: &str) -> Self {
        let name = name.trim();
        MATCH_TYPES
            .iter()
            .find(|(_, n)| *n == name)
            .map_or_else(|| Self::Unknown(name.to_owned()), |(m, _)| m.clone())
    }

    /// Nombre de `fwptypes.h` o el valor desconocido tal como llegó.
    pub fn name(&self) -> &str {
        match self {
            Self::Unknown(text) => text,
            known => MATCH_TYPES
                .iter()
                .find(|(m, _)| m == known)
                .map_or("", |(_, n)| n),
        }
    }
}

/// Valor de una condición: los tipos de `FWP_CONDITION_VALUE0` (`FWP_DATA_TYPE`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ConditionValue {
    /// `FWP_EMPTY`.
    Empty,
    U8(u8),
    U16(u16),
    /// `FWP_UINT32`. Una dirección IPv4 suelta llega así, en orden de host.
    U32(u32),
    U64(u64),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    F32(#[serde(with = "float")] f32),
    F64(#[serde(with = "float")] f64),
    /// `FWP_BYTE_ARRAY16_TYPE`: por ejemplo, una dirección IPv6 suelta.
    ByteArray16([u8; 16]),
    /// `FWP_BYTE_ARRAY6_TYPE`: una dirección MAC.
    ByteArray6([u8; 6]),
    /// `FWP_BYTE_BLOB_TYPE`. El `ALE_APP_ID` es la ruta NT del programa en UTF-16LE con un
    /// cero al final: ver [`ConditionValue::blob_as_utf16`].
    Blob(Vec<u8>),
    /// `FWP_SID`, como texto (`S-1-5-…`).
    Sid(String),
    /// `FWP_SECURITY_DESCRIPTOR_TYPE`, como SDDL (`O:LSD:(A;;CC;;;…)`).
    SecurityDescriptor(String),
    /// `FWP_UNICODE_STRING_TYPE`.
    String(String),
    /// `FWP_V4_ADDR_MASK`.
    V4AddrMask {
        addr: Ipv4Addr,
        mask: Ipv4Addr,
    },
    /// `FWP_V6_ADDR_MASK`.
    V6AddrMask {
        addr: Ipv6Addr,
        prefix_len: u8,
    },
    /// `FWP_RANGE_TYPE`: de `low` a `high`, los dos incluidos.
    Range {
        low: Box<ConditionValue>,
        high: Box<ConditionValue>,
    },
    /// Un tipo que no está en la lista (o uno de token, que ReWALL no interpreta), con su
    /// nombre o número y el valor como texto, tal como llegaron.
    Unknown {
        data_type: String,
        raw: String,
    },
}

impl ConditionValue {
    /// Un *blob* leído como texto UTF-16LE (el `ALE_APP_ID`), sin el cero final.
    pub fn blob_as_utf16(&self) -> Option<String> {
        match self {
            Self::Blob(bytes) => Some(utf16le_to_string(bytes)),
            _ => None,
        }
    }
}

/// Un número de coma flotante que se puede volver a leer: JSON no tiene NaN ni infinitos, y
/// `serde_json` los escribe como `null`, que después no es un número. Esos van por su nombre.
mod float {
    use std::fmt;

    use serde::de::{Error, Unexpected, Visitor};
    use serde::{Deserializer, Serialize, Serializer};

    /// `f32` o `f64`.
    pub trait Float: Copy + Serialize + Into<f64> {
        fn from_f64(value: f64) -> Self;
    }

    impl Float for f64 {
        fn from_f64(value: f64) -> Self {
            value
        }
    }

    impl Float for f32 {
        // Vuelve al `f32` del que salió.
        fn from_f64(value: f64) -> Self {
            value as f32
        }
    }

    pub fn serialize<T: Float, S: Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
        let wide: f64 = (*value).into();
        if wide.is_finite() {
            value.serialize(serializer)
        } else if wide.is_nan() {
            serializer.serialize_str("NaN")
        } else if wide > 0.0 {
            serializer.serialize_str("inf")
        } else {
            serializer.serialize_str("-inf")
        }
    }

    pub fn deserialize<'de, T: Float, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<T, D::Error> {
        deserializer.deserialize_any(FloatVisitor).map(T::from_f64)
    }

    struct FloatVisitor;

    impl Visitor<'_> for FloatVisitor {
        type Value = f64;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("un número, \"NaN\", \"inf\" o \"-inf\"")
        }

        fn visit_f64<E: Error>(self, value: f64) -> Result<f64, E> {
            Ok(value)
        }

        fn visit_i64<E: Error>(self, value: i64) -> Result<f64, E> {
            Ok(value as f64)
        }

        fn visit_u64<E: Error>(self, value: u64) -> Result<f64, E> {
            Ok(value as f64)
        }

        fn visit_str<E: Error>(self, text: &str) -> Result<f64, E> {
            match text {
                "NaN" => Ok(f64::NAN),
                "inf" => Ok(f64::INFINITY),
                "-inf" => Ok(f64::NEG_INFINITY),
                other => Err(E::invalid_value(Unexpected::Str(other), &self)),
            }
        }
    }
}

/// Bytes UTF-16LE (el `appId` de un evento o de un filtro) a texto, hasta el primer cero; un byte suelto
/// al final no cuenta.
///
/// Un sustituto suelto se cambia por `?`, que Windows no admite en un nombre: NTFS sí admite el sustituto,
/// y con `�` la ruta pasaba a ser la de otro archivo que puede existir, con su editor y su firma.
pub fn utf16le_to_string(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0);
    char::decode_utf16(units)
        .map(|c| c.unwrap_or('?'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16z(text: &str) -> Vec<u8> {
        let mut b: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        b.extend_from_slice(&[0, 0]);
        b
    }

    #[test]
    fn match_types() {
        assert_eq!(MatchType::from_raw(0), MatchType::Equal);
        assert_eq!(MatchType::from_raw(5), MatchType::Range);
        assert_eq!(MatchType::from_raw(10), MatchType::NotEqual);
        assert_eq!(MatchType::from_raw(12), MatchType::NotPrefix);
        assert_eq!(MatchType::from_raw(13), MatchType::Unknown("13".into()));
        assert_eq!(
            MatchType::from_name("FWP_MATCH_FLAGS_NONE_SET"),
            MatchType::FlagsNoneSet
        );
        assert_eq!(MatchType::FlagsNoneSet.name(), "FWP_MATCH_FLAGS_NONE_SET");
        let unknown = MatchType::from_name("FWP_MATCH_NUEVO");
        assert_eq!(unknown.name(), "FWP_MATCH_NUEVO");
    }

    #[test]
    fn app_id_blob() {
        let mut bytes = utf16z("\\device\\harddiskvolume3\\x.exe");
        bytes.extend_from_slice(&[0x41, 0]);
        let value = ConditionValue::Blob(bytes);
        assert_eq!(
            value.blob_as_utf16().as_deref(),
            Some("\\device\\harddiskvolume3\\x.exe")
        );
        assert_eq!(ConditionValue::U8(6).blob_as_utf16(), None);
        // Un byte suelto al final se ignora.
        assert_eq!(utf16le_to_string(&[0x61, 0, 0x62]), "a");
    }

    #[test]
    fn serde_round_trip() {
        let values = [
            ConditionValue::Empty,
            ConditionValue::U16(443),
            ConditionValue::Sid("S-1-5-18".into()),
            ConditionValue::V4AddrMask {
                addr: Ipv4Addr::new(192, 0, 2, 0),
                mask: Ipv4Addr::new(255, 255, 255, 0),
            },
            ConditionValue::V6AddrMask {
                addr: "2001:db8::".parse().unwrap(),
                prefix_len: 32,
            },
            ConditionValue::Range {
                low: Box::new(ConditionValue::U16(1)),
                high: Box::new(ConditionValue::U16(1023)),
            },
            ConditionValue::Unknown {
                data_type: "FWP_TOKEN_INFORMATION_TYPE".into(),
                raw: "…".into(),
            },
        ];
        for value in values {
            let json = serde_json::to_string(&value).unwrap();
            assert_eq!(
                serde_json::from_str::<ConditionValue>(&json).unwrap(),
                value
            );
        }
    }

    /// Un filtro ajeno puede llevar un número que JSON no tiene (NaN, infinito): se tiene que poder
    /// leer lo que se escribe, o su diagnóstico no llegaría por el named pipe.
    #[test]
    fn los_numeros_que_no_son_finitos_van_y_vuelven() {
        for n in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 1.5, -0.0] {
            for value in [ConditionValue::F64(n), ConditionValue::F32(n as f32)] {
                let json = serde_json::to_string(&value).unwrap();
                let back: ConditionValue = serde_json::from_str(&json).expect(&json);
                // Como texto: un NaN no es igual que sí mismo.
                assert_eq!(format!("{back:?}"), format!("{value:?}"), "{json}");
            }
        }
        // Los finitos siguen siendo números, y un texto cualquiera no vale.
        assert_eq!(
            serde_json::to_string(&ConditionValue::F64(1.5)).unwrap(),
            r#"{"F64":1.5}"#
        );
        assert!(serde_json::from_str::<ConditionValue>(r#"{"F64":"1.5"}"#).is_err());
    }
}
