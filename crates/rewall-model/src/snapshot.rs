//! `WfpSnapshot`: una foto del estado de WFP, con índices para buscar.

use std::collections::HashMap;

use serde::{Deserialize, Serialize, Serializer};

use crate::{Filter, Key, LayerInfo, Provider, SubLayer};

/// Lo que contiene una foto, sin índices. Es también su forma serializada.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SnapshotParts {
    pub providers: Vec<Provider>,
    pub sublayers: Vec<SubLayer>,
    pub layers: Vec<LayerInfo>,
    pub filters: Vec<Filter>,
}

/// Foto del estado de WFP (de la API o de `netsh wfp show state`), con índices para buscar
/// un filtro por `filterId`, una subcapa o un proveedor por clave y una capa por `layerId`.
///
/// Si una clave o un `filterId` se repite, los índices se quedan con el primero.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(from = "SnapshotParts")]
pub struct WfpSnapshot {
    parts: SnapshotParts,
    filter_by_id: HashMap<u64, usize>,
    sublayer_by_key: HashMap<Key, usize>,
    provider_by_key: HashMap<Key, usize>,
    layer_by_id: HashMap<u16, usize>,
    layer_by_key: HashMap<Key, usize>,
}

fn index<T, K: std::hash::Hash + Eq>(items: &[T], key: impl Fn(&T) -> K) -> HashMap<K, usize> {
    let mut map = HashMap::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        map.entry(key(item)).or_insert(i);
    }
    map
}

impl From<SnapshotParts> for WfpSnapshot {
    fn from(parts: SnapshotParts) -> Self {
        Self {
            filter_by_id: index(&parts.filters, |f| f.filter_id),
            sublayer_by_key: index(&parts.sublayers, |s| s.key.clone()),
            provider_by_key: index(&parts.providers, |p| p.key.clone()),
            layer_by_id: index(&parts.layers, |l| l.layer_id),
            layer_by_key: index(&parts.layers, |l| l.key.clone()),
            parts,
        }
    }
}

impl Serialize for WfpSnapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.parts.serialize(serializer)
    }
}

impl PartialEq for WfpSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.parts == other.parts
    }
}

impl WfpSnapshot {
    pub fn new(parts: SnapshotParts) -> Self {
        parts.into()
    }

    pub fn parts(&self) -> &SnapshotParts {
        &self.parts
    }

    pub fn into_parts(self) -> SnapshotParts {
        self.parts
    }

    pub fn providers(&self) -> &[Provider] {
        &self.parts.providers
    }

    pub fn sublayers(&self) -> &[SubLayer] {
        &self.parts.sublayers
    }

    pub fn layers(&self) -> &[LayerInfo] {
        &self.parts.layers
    }

    pub fn filters(&self) -> &[Filter] {
        &self.parts.filters
    }

    /// El filtro con ese `filterId` (el que trae un evento de descarte).
    pub fn filter_by_id(&self, filter_id: u64) -> Option<&Filter> {
        self.filter_by_id
            .get(&filter_id)
            .and_then(|&i| self.parts.filters.get(i))
    }

    pub fn sublayer(&self, key: &Key) -> Option<&SubLayer> {
        self.sublayer_by_key
            .get(key)
            .and_then(|&i| self.parts.sublayers.get(i))
    }

    pub fn provider(&self, key: &Key) -> Option<&Provider> {
        self.provider_by_key
            .get(key)
            .and_then(|&i| self.parts.providers.get(i))
    }

    /// La capa con ese `layerId` numérico (el que trae un evento de descarte).
    pub fn layer_by_id(&self, layer_id: u16) -> Option<&LayerInfo> {
        self.layer_by_id
            .get(&layer_id)
            .and_then(|&i| self.parts.layers.get(i))
    }

    pub fn layer(&self, key: &Key) -> Option<&LayerInfo> {
        self.layer_by_key
            .get(key)
            .and_then(|&i| self.parts.layers.get(i))
    }

    /// Proveedor que responde de un filtro: su `providerKey` o, si no tiene, el de su subcapa
    /// (un filtro sin proveedor dentro de la subcapa de otro cortafuegos, requisito R05). En
    /// las copias del caso amwall todos sus filtros llevaban `providerKey`.
    pub fn effective_provider<'a>(&'a self, filter: &'a Filter) -> Option<&'a Key> {
        filter.provider_key.as_ref().or_else(|| {
            self.sublayer(&filter.sublayer_key)
                .and_then(|s| s.provider_key.as_ref())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::tests::filter;
    use crate::{ActionType, Flags, Guid, wellknown};

    const AMWALL_PROVIDER: Guid = Guid::from_u128(0x0b1c2d3e_0000_4000_8000_000000000001);
    const AMWALL_SUBLAYER: Guid = Guid::from_u128(0x0b1c2d3e_0000_4000_8000_000000000002);
    const OTHER_PROVIDER: Guid = Guid::from_u128(0x0b1c2d3e_0000_4000_8000_000000000003);

    fn snapshot() -> WfpSnapshot {
        let sublayer = Key::Guid(AMWALL_SUBLAYER);
        let mut with_provider = filter(2, ActionType::Permit, 0, sublayer.clone());
        with_provider.provider_key = Some(Key::Guid(OTHER_PROVIDER));
        WfpSnapshot::new(SnapshotParts {
            providers: vec![Provider {
                key: Key::Guid(AMWALL_PROVIDER),
                name: "amwall".into(),
                description: String::new(),
                flags: Flags::new(1),
                service_name: None,
            }],
            sublayers: vec![SubLayer {
                key: sublayer.clone(),
                name: "amwall sublayer".into(),
                description: String::new(),
                flags: Flags::new(1),
                provider_key: Some(Key::Guid(AMWALL_PROVIDER)),
                weight: 0xffff,
            }],
            layers: vec![LayerInfo {
                key: Key::Guid(wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
                layer_id: 48,
                name: "ALE Connect v4 Layer".into(),
            }],
            filters: vec![
                filter(90255, ActionType::Block, 0x9, sublayer),
                with_provider,
                filter(3, ActionType::Block, 0, Key::Guid(Guid::from_u128(9))),
            ],
        })
    }

    #[test]
    fn effective_provider_from_sublayer() {
        let snap = snapshot();
        let catch_all = snap.filter_by_id(90255).unwrap();
        assert_eq!(catch_all.provider_key, None);
        assert_eq!(
            snap.effective_provider(catch_all),
            Some(&Key::Guid(AMWALL_PROVIDER))
        );
        let provider = snap.effective_provider(catch_all).unwrap();
        assert_eq!(snap.provider(provider).unwrap().name, "amwall");
    }

    #[test]
    fn effective_provider_own_or_none() {
        let snap = snapshot();
        // El proveedor del filtro manda sobre el de la subcapa.
        let own = snap.filter_by_id(2).unwrap();
        assert_eq!(
            snap.effective_provider(own),
            Some(&Key::Guid(OTHER_PROVIDER))
        );
        // Subcapa que no está en la foto: sin proveedor.
        let orphan = snap.filter_by_id(3).unwrap();
        assert_eq!(snap.effective_provider(orphan), None);
    }

    #[test]
    fn indexes() {
        let snap = snapshot();
        assert_eq!(snap.filters().len(), 3);
        assert!(snap.filter_by_id(4).is_none());
        assert_eq!(
            snap.sublayer(&Key::Guid(AMWALL_SUBLAYER)).unwrap().weight,
            0xffff
        );
        let layer = snap.layer_by_id(48).unwrap();
        assert_eq!(layer.key, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        assert_eq!(snap.layer(&layer.key).unwrap().layer_id, 48);
        assert!(snap.layer_by_id(49).is_none());
    }

    #[test]
    fn serde_rebuilds_indexes() {
        let snap = snapshot();
        let json = serde_json::to_string(&snap).unwrap();
        let back: WfpSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(back, snap);
        assert_eq!(back.filter_by_id(90255).unwrap().name, "filtro 90255");
        assert!(back.layer_by_id(48).is_some());
    }
}
