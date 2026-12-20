//! Flags de filtros, proveedores y subcapas (`fwpmtypes.h`, SDK 10.0.26100).

use std::fmt;

use serde::{Deserialize, Serialize};

/// `FWPM_FILTER_FLAG_*`.
pub mod filter {
    pub const PERSISTENT: u32 = 0x1;
    pub const BOOTTIME: u32 = 0x2;
    pub const HAS_PROVIDER_CONTEXT: u32 = 0x4;
    pub const CLEAR_ACTION_RIGHT: u32 = 0x8;
    pub const PERMIT_IF_CALLOUT_UNREGISTERED: u32 = 0x10;
    pub const DISABLED: u32 = 0x20;
    pub const INDEXED: u32 = 0x40;
    pub const HAS_SECURITY_REALM_PROVIDER_CONTEXT: u32 = 0x80;
    pub const SYSTEMOS_ONLY: u32 = 0x100;
    pub const GAMEOS_ONLY: u32 = 0x200;
    pub const SILENT_MODE: u32 = 0x400;
    pub const IPSEC_NO_ACQUIRE_INITIATE: u32 = 0x800;
    /// Así llama Windows 11 (26300, en `netsh wfp`) al bit que el SDK 10.0.26100 llama
    /// `RESERVED0`. Comprobado con la API: los 186 filtros que netsh marca con él traen 0x1000.
    pub const HAS_FILTER_ORIGIN: u32 = 0x1000;
    /// Nombre del SDK 10.0.26100 para [`HAS_FILTER_ORIGIN`].
    pub const RESERVED0: u32 = 0x1000;
    pub const RESERVED1: u32 = 0x2000;
    pub const RESERVED2: u32 = 0x4000;
}

/// `FWPM_PROVIDER_FLAG_*`.
pub mod provider {
    pub const PERSISTENT: u32 = 0x1;
    pub const DISABLED: u32 = 0x10;
}

/// `FWPM_SUBLAYER_FLAG_*`.
pub mod sublayer {
    pub const PERSISTENT: u32 = 0x1;
}

/// Nombres de las flags de un tipo de objeto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlagTable {
    /// Prefijo de los nombres completos: `FWPM_FILTER_FLAG_`.
    pub prefix: &'static str,
    /// Bit y nombre corto (sin el prefijo). Es el nombre que se muestra.
    pub entries: &'static [(u32, &'static str)],
    /// Otros nombres de un bit de `entries`, que se aceptan al leer pero no se muestran.
    pub aliases: &'static [(u32, &'static str)],
}

pub const FILTER_FLAGS: FlagTable = FlagTable {
    prefix: "FWPM_FILTER_FLAG_",
    entries: &[
        (filter::PERSISTENT, "PERSISTENT"),
        (filter::BOOTTIME, "BOOTTIME"),
        (filter::HAS_PROVIDER_CONTEXT, "HAS_PROVIDER_CONTEXT"),
        (filter::CLEAR_ACTION_RIGHT, "CLEAR_ACTION_RIGHT"),
        (
            filter::PERMIT_IF_CALLOUT_UNREGISTERED,
            "PERMIT_IF_CALLOUT_UNREGISTERED",
        ),
        (filter::DISABLED, "DISABLED"),
        (filter::INDEXED, "INDEXED"),
        (
            filter::HAS_SECURITY_REALM_PROVIDER_CONTEXT,
            "HAS_SECURITY_REALM_PROVIDER_CONTEXT",
        ),
        (filter::SYSTEMOS_ONLY, "SYSTEMOS_ONLY"),
        (filter::GAMEOS_ONLY, "GAMEOS_ONLY"),
        (filter::SILENT_MODE, "SILENT_MODE"),
        (
            filter::IPSEC_NO_ACQUIRE_INITIATE,
            "IPSEC_NO_ACQUIRE_INITIATE",
        ),
        (filter::HAS_FILTER_ORIGIN, "HAS_FILTER_ORIGIN"),
        (filter::RESERVED1, "RESERVED1"),
        (filter::RESERVED2, "RESERVED2"),
    ],
    aliases: &[(filter::RESERVED0, "RESERVED0")],
};

pub const PROVIDER_FLAGS: FlagTable = FlagTable {
    prefix: "FWPM_PROVIDER_FLAG_",
    entries: &[
        (provider::PERSISTENT, "PERSISTENT"),
        (provider::DISABLED, "DISABLED"),
    ],
    aliases: &[],
};

pub const SUBLAYER_FLAGS: FlagTable = FlagTable {
    prefix: "FWPM_SUBLAYER_FLAG_",
    entries: &[(sublayer::PERSISTENT, "PERSISTENT")],
    aliases: &[],
};

impl FlagTable {
    /// Bit de un nombre completo (`FWPM_FILTER_FLAG_PERSISTENT`) o corto (`PERSISTENT`), sea
    /// el que se muestra o uno de sus otros nombres.
    pub fn bit(&self, name: &str) -> Option<u32> {
        let short = name.strip_prefix(self.prefix).unwrap_or(name);
        self.entries
            .iter()
            .chain(self.aliases)
            .find(|(_, n)| *n == short)
            .map(|(bit, _)| *bit)
    }
}

/// Flags de un objeto. La API da un número; `netsh wfp` da nombres, y alguno puede no estar
/// en la tabla (un Windows más nuevo puede nombrar un bit que el SDK no trae, como pasó con
/// `FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN` hasta comprobar con la API que es 0x1000). Esos se
/// guardan tal cual en `unknown`: nunca hacen fallar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flags {
    pub bits: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<String>,
}

impl Flags {
    pub fn new(bits: u32) -> Self {
        Self {
            bits,
            unknown: Vec::new(),
        }
    }

    /// Flags a partir de sus nombres (completos o cortos).
    pub fn from_names<'a>(names: impl IntoIterator<Item = &'a str>, table: &FlagTable) -> Self {
        let mut flags = Self::default();
        for name in names {
            let name = name.trim();
            match table.bit(name) {
                Some(bit) => flags.bits |= bit,
                None => flags.unknown.push(name.to_owned()),
            }
        }
        flags
    }

    pub fn contains(&self, bit: u32) -> bool {
        self.bits & bit == bit
    }

    /// Texto corto: `PERSISTENT|CLEAR_ACTION_RIGHT`, los bits sin nombre en hexadecimal y
    /// `-` si no hay ninguno.
    pub fn describe(&self, table: &FlagTable) -> String {
        Described(self, table).to_string()
    }
}

struct Described<'a>(&'a Flags, &'a FlagTable);

impl fmt::Display for Described<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Described(flags, table) = self;
        let mut parts: Vec<String> = table
            .entries
            .iter()
            .filter(|(bit, _)| flags.bits & bit != 0)
            .map(|(_, name)| (*name).to_owned())
            .collect();
        let known = table.entries.iter().fold(0, |acc, (bit, _)| acc | bit);
        if flags.bits & !known != 0 {
            parts.push(format!("0x{:x}", flags.bits & !known));
        }
        parts.extend(
            flags
                .unknown
                .iter()
                .map(|n| n.strip_prefix(table.prefix).unwrap_or(n).to_owned()),
        );
        if parts.is_empty() {
            f.write_str("-")
        } else {
            f.write_str(&parts.join("|"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_like_prototype() {
        let d = |bits| Flags::new(bits).describe(&FILTER_FLAGS);
        assert_eq!(d(0x9), "PERSISTENT|CLEAR_ACTION_RIGHT");
        assert_eq!(d(0), "-");
        assert_eq!(d(0x1004), "HAS_PROVIDER_CONTEXT|HAS_FILTER_ORIGIN");
        assert_eq!(d(0x8001), "PERSISTENT|0x8000");
        assert_eq!(
            Flags::new(0x11).describe(&PROVIDER_FLAGS),
            "PERSISTENT|DISABLED"
        );
    }

    #[test]
    fn from_names_keeps_unknown() {
        let flags = Flags::from_names(
            [
                "FWPM_FILTER_FLAG_PERSISTENT",
                "CLEAR_ACTION_RIGHT",
                "FWPM_FILTER_FLAG_INVENTADO",
            ],
            &FILTER_FLAGS,
        );
        assert_eq!(flags.bits, filter::PERSISTENT | filter::CLEAR_ACTION_RIGHT);
        assert_eq!(flags.unknown, ["FWPM_FILTER_FLAG_INVENTADO"]);
        assert!(flags.contains(filter::CLEAR_ACTION_RIGHT));
        assert!(!flags.contains(filter::DISABLED));
        assert_eq!(
            flags.describe(&FILTER_FLAGS),
            "PERSISTENT|CLEAR_ACTION_RIGHT|INVENTADO"
        );
        assert_eq!(SUBLAYER_FLAGS.bit("FWPM_SUBLAYER_FLAG_PERSISTENT"), Some(1));
    }

    /// netsh de Windows 11 escribe `HAS_FILTER_ORIGIN` y la API da 0x1000 en los mismos
    /// filtros (test de administrador `snapshot_coincide_con_netsh_wfp_show_state`): con los dos
    /// nombres, netsh y la API dan las mismas flags.
    #[test]
    fn has_filter_origin_es_el_bit_0x1000_que_el_sdk_llama_reserved0() {
        for name in [
            "FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN",
            "HAS_FILTER_ORIGIN",
            "FWPM_FILTER_FLAG_RESERVED0",
        ] {
            let flags = Flags::from_names([name, "FWPM_FILTER_FLAG_PERSISTENT"], &FILTER_FLAGS);
            assert_eq!(flags, Flags::new(0x1001), "{name}");
        }
        assert_eq!(filter::HAS_FILTER_ORIGIN, filter::RESERVED0);
        // Se muestra con el nombre de Windows, no con el del SDK.
        assert_eq!(
            Flags::new(0x1001).describe(&FILTER_FLAGS),
            "PERSISTENT|HAS_FILTER_ORIGIN"
        );
    }
}
