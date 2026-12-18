//! Las capas de WFP que le importan a ReWALL: tabla GUID ↔ nombre.
//!
//! Son las capas ALE (conexión saliente, aceptación de entrada, asignación de recursos,
//! escucha y flujo establecido) y las de transporte de entrada y salida, en v4 y v6, con sus
//! `*_DISCARD`. Los GUID salen de `fwpmu.h` (Windows SDK 10.0.26100), a través de
//! [`crate::wellknown`]; el prompt 11 los contrasta con las constantes del crate `windows`.

use serde::{Deserialize, Serialize};

use crate::wellknown as wk;
use crate::{Guid, Key};

/// Versión de IP de una capa.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpVersion {
    V4,
    V6,
}

/// Una capa de la tabla.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KnownLayer {
    pub key: Guid,
    /// Nombre de `fwpmu.h`, como lo escribe `netsh wfp`: `FWPM_LAYER_ALE_AUTH_CONNECT_V4`.
    pub name: &'static str,
}

impl KnownLayer {
    /// Nombre sin el prefijo `FWPM_LAYER_`: `ALE_AUTH_CONNECT_V4`.
    pub fn short_name(&self) -> &'static str {
        self.name.strip_prefix("FWPM_LAYER_").unwrap_or(self.name)
    }

    /// `true` en las capas `*_DISCARD`, que solo ven lo que ya se descartó.
    pub fn is_discard(&self) -> bool {
        self.name.ends_with("_DISCARD")
    }

    pub fn ip_version(&self) -> IpVersion {
        if self.name.contains("_V6") {
            IpVersion::V6
        } else {
            IpVersion::V4
        }
    }
}

macro_rules! layers {
    ($($name:ident),* $(,)?) => {
        /// Las capas de la tabla.
        pub const LAYERS: &[KnownLayer] = &[
            $(KnownLayer { key: wk::$name, name: stringify!($name) },)*
        ];
    };
}

layers![
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6_DISCARD,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4_DISCARD,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_DISCARD,
    FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
    FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4_DISCARD,
    FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
    FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6_DISCARD,
    FWPM_LAYER_ALE_AUTH_LISTEN_V4,
    FWPM_LAYER_ALE_AUTH_LISTEN_V4_DISCARD,
    FWPM_LAYER_ALE_AUTH_LISTEN_V6,
    FWPM_LAYER_ALE_AUTH_LISTEN_V6_DISCARD,
    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4,
    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4_DISCARD,
    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6,
    FWPM_LAYER_ALE_FLOW_ESTABLISHED_V6_DISCARD,
    FWPM_LAYER_INBOUND_TRANSPORT_V4,
    FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
    FWPM_LAYER_INBOUND_TRANSPORT_V6,
    FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V4_DISCARD,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
    FWPM_LAYER_OUTBOUND_TRANSPORT_V6_DISCARD,
];

/// La capa de la tabla con esa clave.
pub fn layer_by_key(key: Guid) -> Option<&'static KnownLayer> {
    LAYERS.iter().find(|l| l.key == key)
}

/// La capa de la tabla con ese nombre, con o sin el prefijo `FWPM_LAYER_`.
pub fn layer_by_name(name: &str) -> Option<&'static KnownLayer> {
    LAYERS
        .iter()
        .find(|l| l.name == name || l.short_name() == name)
}

/// Nombre de la capa de una clave, si está en la tabla.
pub fn layer_name(key: &Key) -> Option<&'static str> {
    key.guid().and_then(layer_by_key).map(|l| l.name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GUID copiados a mano de `fwpmu.h` (SDK 10.0.26100) para comprobar la tabla generada.
    const EXPECTED: &[(&str, &str)] = &[
        (
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
            "{c38d57d1-05a7-4c33-904f-7fbceee60e82}",
        ),
        (
            "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
            "{4a72393b-319f-44bc-84c3-ba54dcb3b6b4}",
        ),
        (
            "FWPM_LAYER_ALE_AUTH_CONNECT_V4_DISCARD",
            "{d632a801-f5ba-4ad6-96e3-607017d9836a}",
        ),
        (
            "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
            "{e1cd9fe7-f4b5-4273-96c0-592e487b8650}",
        ),
        (
            "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6_DISCARD",
            "{89455b97-dbe1-453f-a224-13da895af396}",
        ),
        (
            "FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4",
            "{1247d66d-0b60-4a15-8d44-7155d0f53a0c}",
        ),
        (
            "FWPM_LAYER_ALE_AUTH_LISTEN_V6",
            "{7ac9de24-17dd-4814-b4bd-a9fbc95a321b}",
        ),
        (
            "FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4",
            "{af80470a-5596-4c13-9992-539e6fe57967}",
        ),
        (
            "FWPM_LAYER_INBOUND_TRANSPORT_V4",
            "{5926dfc8-e3cf-4426-a283-dc393f5d0f9d}",
        ),
        (
            "FWPM_LAYER_OUTBOUND_TRANSPORT_V6_DISCARD",
            "{f433df69-ccbd-482e-b9b2-57165658c3b3}",
        ),
    ];

    #[test]
    fn table_has_every_layer_once() {
        assert_eq!(LAYERS.len(), 28);
        for (i, a) in LAYERS.iter().enumerate() {
            for b in &LAYERS[i + 1..] {
                assert_ne!(a.key, b.key, "{} y {} repiten GUID", a.name, b.name);
            }
        }
        assert_eq!(LAYERS.iter().filter(|l| l.is_discard()).count(), 14);
        let v6 = LAYERS
            .iter()
            .filter(|l| l.ip_version() == IpVersion::V6)
            .count();
        assert_eq!(v6, 14);
    }

    #[test]
    fn guid_to_name() {
        for (name, guid) in EXPECTED {
            let key: Guid = guid.parse().unwrap();
            assert_eq!(layer_by_key(key).map(|l| l.name), Some(*name));
            assert_eq!(layer_name(&Key::Guid(key)), Some(*name));
        }
        assert_eq!(layer_by_key(Guid::from_u128(1)), None);
        assert_eq!(layer_name(&Key::Unknown("FWPM_LAYER_X".into())), None);
    }

    #[test]
    fn name_to_guid() {
        for (name, guid) in EXPECTED {
            let key: Guid = guid.parse().unwrap();
            assert_eq!(layer_by_name(name).map(|l| l.key), Some(key));
            let short = name.strip_prefix("FWPM_LAYER_").unwrap();
            assert_eq!(layer_by_name(short).map(|l| l.key), Some(key));
            assert_eq!(Key::parse(name), Key::Guid(key));
        }
        assert!(layer_by_name("FWPM_LAYER_INBOUND_IPPACKET_V4").is_none());
        assert!(layer_by_name("").is_none());
    }

    #[test]
    fn layer_traits() {
        let l = layer_by_name("ALE_AUTH_CONNECT_V6_DISCARD").unwrap();
        assert!(l.is_discard());
        assert_eq!(l.ip_version(), IpVersion::V6);
        assert_eq!(l.short_name(), "ALE_AUTH_CONNECT_V6_DISCARD");
        let l = layer_by_name("FWPM_LAYER_ALE_AUTH_CONNECT_V4").unwrap();
        assert!(!l.is_discard());
        assert_eq!(l.ip_version(), IpVersion::V4);
    }
}
