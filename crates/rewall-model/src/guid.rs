//! `Guid`: identificador de 16 bytes de los objetos de WFP.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// GUID de 16 bytes. Se guarda como un `u128` en el orden en que se escribe, así que
/// `Guid::from_u128(0xc38d57d1_05a7_4c33_904f_7fbceee60e82)` es
/// `{c38d57d1-05a7-4c33-904f-7fbceee60e82}` (igual que `windows::core::GUID::from_u128`).
///
/// Se muestra en minúsculas y entre llaves, como `netsh wfp`. Se lee con o sin llaves y en
/// mayúsculas o minúsculas.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Guid(u128);

impl Guid {
    /// GUID a partir de su valor escrito como un número de 128 bits.
    pub const fn from_u128(value: u128) -> Self {
        Self(value)
    }

    /// El valor como número de 128 bits (orden de escritura).
    pub const fn to_u128(self) -> u128 {
        self.0
    }

    /// GUID a partir de los campos de la estructura `GUID` de Windows.
    pub const fn from_fields(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        Self(
            ((data1 as u128) << 96)
                | ((data2 as u128) << 80)
                | ((data3 as u128) << 64)
                | (u64::from_be_bytes(data4) as u128),
        )
    }

    /// Los campos de la estructura `GUID` de Windows: `(data1, data2, data3, data4)`.
    pub const fn to_fields(self) -> (u32, u16, u16, [u8; 8]) {
        (
            (self.0 >> 96) as u32,
            (self.0 >> 80) as u16,
            (self.0 >> 64) as u16,
            (self.0 as u64).to_be_bytes(),
        )
    }

    /// Los 16 bytes en el orden en que se escriben.
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(
            f,
            "{{{:08x}-{:04x}-{:04x}-{:04x}-{:012x}}}",
            (v >> 96) as u32,
            (v >> 80) as u16,
            (v >> 64) as u16,
            (v >> 48) as u16,
            v & 0xffff_ffff_ffff
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Por qué un texto no es un GUID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuidParseError {
    #[error("el GUID «{0}» no tiene 36 caracteres (32 cifras hexadecimales y 4 guiones)")]
    Length(String),
    #[error("el GUID «{0}» no tiene los guiones en su sitio (8-4-4-4-12)")]
    Hyphens(String),
    #[error("el GUID «{0}» tiene caracteres que no son hexadecimales")]
    NotHex(String),
    #[error("el GUID «{0}» abre una llave y no la cierra, o al revés")]
    Braces(String),
}

impl FromStr for Guid {
    type Err = GuidParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let text = s.trim();
        let inner = match (text.strip_prefix('{'), text.ends_with('}')) {
            (Some(rest), true) => &rest[..rest.len() - 1],
            (None, false) => text,
            _ => return Err(GuidParseError::Braces(s.to_owned())),
        };
        if !inner.is_ascii() {
            return Err(GuidParseError::NotHex(s.to_owned()));
        }
        if inner.len() != 36 {
            return Err(GuidParseError::Length(s.to_owned()));
        }
        let mut value: u128 = 0;
        for (i, c) in inner.chars().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != '-' {
                    return Err(GuidParseError::Hyphens(s.to_owned()));
                }
                continue;
            }
            let digit = c
                .to_digit(16)
                .ok_or_else(|| GuidParseError::NotHex(s.to_owned()))?;
            value = (value << 4) | u128::from(digit);
        }
        Ok(Self(value))
    }
}

impl Serialize for Guid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Guid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REWALL_PROVIDER: Guid = Guid::from_u128(0xf8e9033f_19be_4a90_8429_34183a59d599);

    #[test]
    fn display_like_netsh() {
        assert_eq!(
            REWALL_PROVIDER.to_string(),
            "{f8e9033f-19be-4a90-8429-34183a59d599}"
        );
        // Ceros a la izquierda en todos los grupos.
        assert_eq!(
            Guid::from_u128(1).to_string(),
            "{00000000-0000-0000-0000-000000000001}"
        );
    }

    #[test]
    fn round_trip() {
        let text = REWALL_PROVIDER.to_string();
        assert_eq!(text.parse::<Guid>(), Ok(REWALL_PROVIDER));
        for g in [Guid::default(), Guid::from_u128(u128::MAX), REWALL_PROVIDER] {
            assert_eq!(g.to_string().parse::<Guid>(), Ok(g));
        }
    }

    #[test]
    fn parse_uppercase_and_without_braces() {
        let expected = Ok(REWALL_PROVIDER);
        assert_eq!(
            "{F8E9033F-19BE-4A90-8429-34183A59D599}".parse::<Guid>(),
            expected
        );
        assert_eq!(
            "f8e9033f-19be-4a90-8429-34183a59d599".parse::<Guid>(),
            expected
        );
        assert_eq!(
            "  F8e9033f-19BE-4a90-8429-34183a59D599 ".parse::<Guid>(),
            expected
        );
    }

    #[test]
    fn parse_errors() {
        let bad = |s: &str| s.parse::<Guid>().unwrap_err();
        assert!(matches!(bad(""), GuidParseError::Length(_)));
        assert!(matches!(
            bad("f8e9033f-19be-4a90-8429-34183a59d59"),
            GuidParseError::Length(_)
        ));
        assert!(matches!(
            bad("f8e9033f-19be-4a90-8429-34183a59d5999"),
            GuidParseError::Length(_)
        ));
        assert!(matches!(
            bad("f8e9033f019be-4a90-8429-34183a59d599"),
            GuidParseError::Hyphens(_)
        ));
        assert!(matches!(
            bad("g8e9033f-19be-4a90-8429-34183a59d599"),
            GuidParseError::NotHex(_)
        ));
        assert!(matches!(
            bad("{f8e9033f-19be-4a90-8429-34183a59d599"),
            GuidParseError::Braces(_)
        ));
        assert!(matches!(
            bad("f8e9033f-19be-4a90-8429-34183a59d599}"),
            GuidParseError::Braces(_)
        ));
        // «ñ» ocupa dos bytes: 36 bytes, pero no es un GUID.
        assert!(matches!(
            bad("f8e9033f-19be-4a90-8429-34183a59d5ñ"),
            GuidParseError::NotHex(_)
        ));
    }

    #[test]
    fn windows_fields() {
        let (d1, d2, d3, d4) = REWALL_PROVIDER.to_fields();
        assert_eq!((d1, d2, d3), (0xf8e9033f, 0x19be, 0x4a90));
        assert_eq!(d4, [0x84, 0x29, 0x34, 0x18, 0x3a, 0x59, 0xd5, 0x99]);
        assert_eq!(Guid::from_fields(d1, d2, d3, d4), REWALL_PROVIDER);
        assert_eq!(REWALL_PROVIDER.to_bytes()[..4], [0xf8, 0xe9, 0x03, 0x3f]);
    }

    #[test]
    fn serde_as_text() {
        let json = serde_json::to_string(&REWALL_PROVIDER).unwrap();
        assert_eq!(json, "\"{f8e9033f-19be-4a90-8429-34183a59d599}\"");
        assert_eq!(
            serde_json::from_str::<Guid>(&json).unwrap(),
            REWALL_PROVIDER
        );
        assert!(serde_json::from_str::<Guid>("\"no\"").is_err());
    }
}
