//! `Key`: la clave de un objeto de WFP (capa, subcapa, proveedor, campo o callout) y la tabla
//! de nombres conocidos.

use std::convert::Infallible;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{Guid, wellknown};

/// Nombre conocido (`FWPM_LAYER_…`, `FWPM_CONDITION_…`…) de un GUID de `fwpmu.h`.
pub fn known_name(guid: Guid) -> Option<&'static str> {
    let table = wellknown::BY_GUID;
    table
        .binary_search_by(|(g, _)| g.cmp(&guid))
        .ok()
        .map(|i| table[i].1)
}

/// GUID de un nombre conocido de `fwpmu.h` (exacto, como lo escribe `netsh wfp`).
pub fn known_guid(name: &str) -> Option<Guid> {
    let table = wellknown::BY_NAME;
    table
        .binary_search_by(|(n, _)| (*n).cmp(name))
        .ok()
        .map(|i| table[i].1)
}

/// Clave de un objeto de WFP.
///
/// La API siempre da un GUID; `netsh wfp` escribe el nombre (`FWPM_SUBLAYER_MPSSVC_WF`) si lo
/// conoce y el GUID si no. [`Key::parse`] convierte los nombres de `fwpmu.h` en su GUID, así
/// que las dos fuentes dan la misma clave. Un nombre que no está en la tabla (por ejemplo, de
/// una versión de Windows más nueva que el SDK) se guarda tal cual en `Unknown`: nunca falla.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    Guid(Guid),
    Unknown(String),
}

impl Key {
    /// Lee una clave: un GUID (con o sin llaves), un nombre conocido o, si no es ninguno de los
    /// dos, el texto tal cual.
    pub fn parse(text: &str) -> Self {
        let text = text.trim();
        if let Ok(guid) = text.parse::<Guid>() {
            return Self::Guid(guid);
        }
        match known_guid(text) {
            Some(guid) => Self::Guid(guid),
            None => Self::Unknown(text.to_owned()),
        }
    }

    /// El GUID, si se conoce.
    pub fn guid(&self) -> Option<Guid> {
        match self {
            Self::Guid(g) => Some(*g),
            Self::Unknown(_) => None,
        }
    }

    /// El nombre conocido o, si la clave es un nombre desconocido, ese nombre.
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Guid(g) => known_name(*g),
            Self::Unknown(n) => Some(n),
        }
    }
}

impl From<Guid> for Key {
    fn from(guid: Guid) -> Self {
        Self::Guid(guid)
    }
}

impl PartialEq<Guid> for Key {
    fn eq(&self, other: &Guid) -> bool {
        self.guid() == Some(*other)
    }
}

impl FromStr for Key {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse(s))
    }
}

/// El GUID entre llaves o el nombre desconocido (no el nombre conocido: así la ida y vuelta
/// por texto da siempre la misma clave).
impl fmt::Display for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Guid(g) => fmt::Display::fmt(g, f),
            Self::Unknown(n) => f.write_str(n),
        }
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) if self.guid().is_some() => write!(f, "{self} ({name})"),
            _ => fmt::Display::fmt(self, f),
        }
    }
}

impl Serialize for Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::parse(&String::deserialize(deserializer)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wellknown::*;

    #[test]
    fn tables_are_sorted_and_consistent() {
        assert_eq!(BY_NAME.len(), 318);
        assert_eq!(BY_GUID.len(), BY_NAME.len());
        assert!(BY_NAME.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(BY_GUID.windows(2).all(|w| w[0].0 < w[1].0));
        for (name, guid) in BY_NAME {
            assert_eq!(known_name(*guid), Some(*name));
            assert_eq!(known_guid(name), Some(*guid));
        }
    }

    #[test]
    fn names_netsh_writes() {
        assert_eq!(
            known_guid("FWPM_CONDITION_ALE_APP_ID").map(|g| g.to_string()),
            Some("{d78e1e87-8644-4ea5-9437-d809ecefc971}".to_owned())
        );
        assert_eq!(
            known_name(FWPM_SUBLAYER_MPSSVC_WF),
            Some("FWPM_SUBLAYER_MPSSVC_WF")
        );
        assert_eq!(known_guid("FWPM_CONDITION_NO_EXISTE"), None);
    }

    #[test]
    fn parse_key() {
        let by_name = Key::parse("FWPM_PROVIDER_MPSSVC_WF");
        let by_guid = Key::parse(&FWPM_PROVIDER_MPSSVC_WF.to_string().to_uppercase());
        assert_eq!(by_name, Key::Guid(FWPM_PROVIDER_MPSSVC_WF));
        assert_eq!(by_name, by_guid);
        assert_eq!(by_name.name(), Some("FWPM_PROVIDER_MPSSVC_WF"));
        assert_eq!(by_name, FWPM_PROVIDER_MPSSVC_WF);

        let unknown = Key::parse(" FWPM_SUBLAYER_DEL_FUTURO ");
        assert_eq!(unknown, Key::Unknown("FWPM_SUBLAYER_DEL_FUTURO".to_owned()));
        assert_eq!(unknown.guid(), None);
        assert_eq!(unknown.name(), Some("FWPM_SUBLAYER_DEL_FUTURO"));

        // Un GUID que no está en la tabla sigue siendo un GUID.
        let amwall_like = Key::parse("{0b1c2d3e-0000-4000-8000-000000000001}");
        assert!(amwall_like.guid().is_some());
        assert_eq!(amwall_like.name(), None);
    }

    #[test]
    fn serde_round_trip() {
        for key in [
            Key::Guid(FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            Key::Unknown("FWPM_LAYER_DEL_FUTURO".to_owned()),
        ] {
            let json = serde_json::to_string(&key).unwrap();
            assert_eq!(serde_json::from_str::<Key>(&json).unwrap(), key);
        }
    }
}
