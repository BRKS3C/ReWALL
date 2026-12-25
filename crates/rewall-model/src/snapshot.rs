//! `WfpSnapshot`: una foto del estado de WFP, con índices para buscar.

use std::collections::HashMap;

use serde::{Deserialize, Serialize, Serializer};

use crate::{Filter, Key, LayerInfo, Provider, SubLayer, work};

/// Tope de caracteres de un nombre (filtro, subcapa, capa, proveedor y servicio). Los de las copias
/// reales no pasan de 141. Los nombres se copian al explicar y al listar (una vez por subcapa o
/// por excepción), así que uno enorme multiplicado agotaba la memoria (auditoría de la fase 2,
/// F-a3d869a183, F-c6a9de500f y F-e8dfba54e0).
pub const MAX_NAME_CHARS: usize = 512;
/// Tope de caracteres de una descripción (las reales no pasan de 260).
pub const MAX_DESCRIPTION_CHARS: usize = 1024;

/// Recorta `text` a `max` caracteres y añade `…` si le sobraban. Recortar lo ya recortado no
/// cambia nada.
pub fn cut_text(text: &mut String, max: usize) {
    if let Some((end, _)) = text.char_indices().nth(max) {
        text.truncate(end);
        text.push('…');
        // Lo recortado no se queda ocupando memoria.
        text.shrink_to_fit();
    }
}

/// Recorta los nombres y descripciones de la foto (netsh y la API en vivo pasan por aquí).
fn cut_names(parts: &mut SnapshotParts) {
    let name = |t: &mut String| cut_text(t, MAX_NAME_CHARS);
    let description = |t: &mut String| cut_text(t, MAX_DESCRIPTION_CHARS);
    for p in &mut parts.providers {
        name(&mut p.name);
        description(&mut p.description);
        p.service_name.as_mut().map(name);
    }
    for s in &mut parts.sublayers {
        name(&mut s.name);
        description(&mut s.description);
    }
    for l in &mut parts.layers {
        name(&mut l.name);
    }
    for f in &mut parts.filters {
        name(&mut f.name);
        description(&mut f.description);
    }
}

/// Lo que contiene una foto, sin índices. Es también su forma serializada.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SnapshotParts {
    pub providers: Vec<Provider>,
    pub sublayers: Vec<SubLayer>,
    pub layers: Vec<LayerInfo>,
    pub filters: Vec<Filter>,
}

/// Foto del estado de WFP (de la API o de `netsh wfp show state`), con índices para buscar
/// un filtro por `filterId`, una subcapa o un proveedor por clave, una capa por `layerId` y los
/// filtros y las subcapas de cada proveedor.
///
/// Si una clave o un `filterId` se repite, los índices se quedan con el primero.
///
/// Los recorridos enteros ([`Self::filters`], [`Self::sublayers`], [`Self::providers`]) cobran
/// todos sus elementos al contador de los tests de coste ([`crate::work`]), y los índices por
/// proveedor solo los que devuelven: así un test ve si algo recorre la foto entera por cada
/// elemento (auditoría de la fase 1, F-9fc9003852).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(from = "SnapshotParts")]
pub struct WfpSnapshot {
    parts: SnapshotParts,
    filter_by_id: HashMap<u64, usize>,
    sublayer_by_key: HashMap<Key, usize>,
    provider_by_key: HashMap<Key, usize>,
    layer_by_id: HashMap<u16, usize>,
    layer_by_key: HashMap<Key, usize>,
    /// Los filtros de los que responde cada proveedor ([`WfpSnapshot::effective_provider`]),
    /// en el orden de la foto.
    filters_by_provider: HashMap<Key, Vec<usize>>,
    /// Las subcapas de cada proveedor, en el orden de la foto.
    sublayers_by_provider: HashMap<Key, Vec<usize>>,
}

fn index<T, K: std::hash::Hash + Eq>(items: &[T], key: impl Fn(&T) -> K) -> HashMap<K, usize> {
    let mut map = HashMap::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        map.entry(key(item)).or_insert(i);
    }
    map
}

/// Las posiciones de los elementos de cada grupo, en orden; los que no tienen grupo no están.
fn group<'a, T>(
    items: &'a [T],
    key: impl Fn(&'a T) -> Option<&'a Key>,
) -> HashMap<Key, Vec<usize>> {
    let mut map: HashMap<Key, Vec<usize>> = HashMap::new();
    for (i, item) in items.iter().enumerate() {
        if let Some(k) = key(item) {
            // La clave se copia solo la primera vez: copiarla por cada elemento sería trabajo
            // proporcional a elementos × longitud (auditoría de la fase 2, F-325e2a0e76).
            match map.get_mut(k) {
                Some(positions) => positions.push(i),
                None => {
                    map.insert(k.clone(), vec![i]);
                }
            }
        }
    }
    map
}

impl From<SnapshotParts> for WfpSnapshot {
    fn from(mut parts: SnapshotParts) -> Self {
        cut_names(&mut parts);
        let sublayer_by_key = index(&parts.sublayers, |s| s.key.clone());
        // Como `effective_provider`: el del filtro o, si no tiene, el de su subcapa.
        let filters_by_provider = group(&parts.filters, |f| {
            f.provider_key.as_ref().or_else(|| {
                sublayer_by_key
                    .get(&f.sublayer_key)
                    .and_then(|&i| parts.sublayers.get(i))
                    .and_then(|s| s.provider_key.as_ref())
            })
        });
        let sublayers_by_provider = group(&parts.sublayers, |s| s.provider_key.as_ref());
        Self {
            filter_by_id: index(&parts.filters, |f| f.filter_id),
            sublayer_by_key,
            provider_by_key: index(&parts.providers, |p| p.key.clone()),
            layer_by_id: index(&parts.layers, |l| l.layer_id),
            layer_by_key: index(&parts.layers, |l| l.key.clone()),
            filters_by_provider,
            sublayers_by_provider,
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
        work::charge(self.parts.providers.len());
        &self.parts.providers
    }

    pub fn sublayers(&self) -> &[SubLayer] {
        work::charge(self.parts.sublayers.len());
        &self.parts.sublayers
    }

    pub fn layers(&self) -> &[LayerInfo] {
        &self.parts.layers
    }

    pub fn filters(&self) -> &[Filter] {
        work::charge(self.parts.filters.len());
        &self.parts.filters
    }

    /// Los filtros de los que responde ese proveedor ([`Self::effective_provider`]), en el
    /// orden de la foto, sin recorrer los demás.
    pub fn filters_of_provider<'a>(
        &'a self,
        provider: &Key,
    ) -> impl Iterator<Item = &'a Filter> + use<'a> {
        let list = self
            .filters_by_provider
            .get(provider)
            .map_or(&[][..], Vec::as_slice);
        work::charge(list.len());
        list.iter().filter_map(|&i| self.parts.filters.get(i))
    }

    /// Las subcapas de ese proveedor, en el orden de la foto, sin recorrer las demás.
    pub fn sublayers_of_provider<'a>(
        &'a self,
        provider: &Key,
    ) -> impl Iterator<Item = &'a SubLayer> + use<'a> {
        let list = self
            .sublayers_by_provider
            .get(provider)
            .map_or(&[][..], Vec::as_slice);
        work::charge(list.len());
        list.iter().filter_map(|&i| self.parts.sublayers.get(i))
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

    /// Añade un filtro que se ha leído después que la foto.
    pub fn add_filter(&mut self, filter: Filter) {
        let i = self.parts.filters.len();
        if let Some(provider) = self.effective_provider(&filter).cloned() {
            self.filters_by_provider
                .entry(provider)
                .or_default()
                .push(i);
        }
        self.filter_by_id.entry(filter.filter_id).or_insert(i);
        self.parts.filters.push(filter);
    }

    /// Conserva de una foto anterior un filtro que ya no está en esta, con su subcapa y su proveedor:
    /// un cortafuegos con una sesión dinámica se los lleva todos a la vez al cerrarse.
    pub fn keep_filter(&mut self, older: &Self, filter_id: u64) {
        if self.filter_by_id(filter_id).is_some() {
            return;
        }
        let Some(filter) = older.filter_by_id(filter_id) else {
            return;
        };
        if let Some(provider) = older
            .effective_provider(filter)
            .and_then(|key| older.provider(key))
            .filter(|provider| self.provider(&provider.key).is_none())
        {
            let i = self.parts.providers.len();
            self.provider_by_key.insert(provider.key.clone(), i);
            self.parts.providers.push(provider.clone());
        }
        if let Some(sublayer) = older
            .sublayer(&filter.sublayer_key)
            .filter(|sublayer| self.sublayer(&sublayer.key).is_none())
        {
            let i = self.parts.sublayers.len();
            self.sublayer_by_key.insert(sublayer.key.clone(), i);
            if let Some(provider) = &sublayer.provider_key {
                self.sublayers_by_provider
                    .entry(provider.clone())
                    .or_default()
                    .push(i);
            }
            self.parts.sublayers.push(sublayer.clone());
        }
        self.add_filter(filter.clone());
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
    fn los_indices_por_proveedor_coinciden_con_el_proveedor_que_responde() {
        let snap = snapshot();
        // Cada filtro está en el índice del proveedor que responde de él, y solo ahí.
        for f in snap.filters() {
            for p in [AMWALL_PROVIDER, OTHER_PROVIDER, Guid::from_u128(9)] {
                let key = Key::Guid(p);
                let listed = snap
                    .filters_of_provider(&key)
                    .any(|g| g.filter_id == f.filter_id);
                assert_eq!(
                    listed,
                    snap.effective_provider(f) == Some(&key),
                    "{}",
                    f.filter_id
                );
            }
        }
        let amwall: Vec<u64> = snap
            .filters_of_provider(&Key::Guid(AMWALL_PROVIDER))
            .map(|f| f.filter_id)
            .collect();
        assert_eq!(amwall, [90255]);
        let sublayers: Vec<&Key> = snap
            .sublayers_of_provider(&Key::Guid(AMWALL_PROVIDER))
            .map(|s| &s.key)
            .collect();
        assert_eq!(sublayers, [&Key::Guid(AMWALL_SUBLAYER)]);
        assert_eq!(
            snap.sublayers_of_provider(&Key::Guid(OTHER_PROVIDER))
                .count(),
            0
        );
    }

    /// Lo que se añade queda como si la foto se hubiera leído con ello.
    #[test]
    fn un_filtro_anadido_o_conservado_esta_en_todos_los_indices() {
        let old = snapshot();
        let same_as_read = |snap: &WfpSnapshot| {
            let read = WfpSnapshot::new(snap.parts().clone());
            assert_eq!(snap.filter_by_id, read.filter_by_id);
            assert_eq!(snap.sublayer_by_key, read.sublayer_by_key);
            assert_eq!(snap.provider_by_key, read.provider_by_key);
            assert_eq!(snap.filters_by_provider, read.filters_by_provider);
            assert_eq!(snap.sublayers_by_provider, read.sublayers_by_provider);
        };

        let mut snap = snapshot();
        snap.add_filter(filter(7, ActionType::Block, 0, Key::Guid(AMWALL_SUBLAYER)));
        assert_eq!(snap.filters().len(), 4);
        same_as_read(&snap);

        // El cortafuegos se ha cerrado: se fueron el filtro, su subcapa y su proveedor.
        let mut now = WfpSnapshot::new(SnapshotParts {
            layers: old.layers().to_vec(),
            ..SnapshotParts::default()
        });
        now.keep_filter(&old, 90255);
        now.keep_filter(&old, 90255);
        now.keep_filter(&old, 4);
        let kept = now.filter_by_id(90255).unwrap();
        let provider = now.effective_provider(kept).unwrap();
        assert_eq!(now.provider(provider).unwrap().name, "amwall");
        assert_eq!(now.filters().len(), 1, "ni repetido ni inventado");
        same_as_read(&now);

        // Lo que sigue ahí es lo de ahora, no lo de antes.
        let mut parts = snapshot().into_parts();
        parts.filters.clear();
        parts.sublayers[0].weight = 7;
        let mut now = WfpSnapshot::new(parts);
        now.keep_filter(&old, 90255);
        let sublayer = now.sublayer(&Key::Guid(AMWALL_SUBLAYER)).unwrap();
        assert_eq!((sublayer.weight, now.sublayers().len()), (7, 1));
        same_as_read(&now);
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

    /// Auditoría de la fase 2 (`F-a3d869a183`, `F-c6a9de500f`, `F-e8dfba54e0`): los nombres y
    /// descripciones se recortan, porque se copian al explicar y al listar.
    #[test]
    fn los_nombres_enormes_se_recortan() {
        let mut parts = snapshot().into_parts();
        let long = "ñ".repeat(100_000);
        parts.providers[0].name = long.clone();
        parts.providers[0].description = long.clone();
        parts.providers[0].service_name = Some(long.clone());
        parts.sublayers[0].name = long.clone();
        parts.layers[0].name = long.clone();
        parts.filters[0].name = long.clone();
        parts.filters[0].description = long;
        let snap = WfpSnapshot::new(parts);
        let p = &snap.providers()[0];
        let count = |s: &str| s.chars().count();
        assert_eq!(count(&p.name), MAX_NAME_CHARS + 1);
        assert!(p.name.ends_with('…'));
        assert_eq!(count(&p.description), MAX_DESCRIPTION_CHARS + 1);
        assert_eq!(
            count(p.service_name.as_deref().unwrap()),
            MAX_NAME_CHARS + 1
        );
        assert_eq!(count(&snap.sublayers()[0].name), MAX_NAME_CHARS + 1);
        assert_eq!(count(&snap.parts().layers[0].name), MAX_NAME_CHARS + 1);
        assert_eq!(count(&snap.filters()[0].name), MAX_NAME_CHARS + 1);
        assert_eq!(
            count(&snap.filters()[0].description),
            MAX_DESCRIPTION_CHARS + 1
        );
        // Recortar lo ya recortado no cambia nada, y un nombre corto no se toca.
        assert_eq!(WfpSnapshot::new(snap.parts().clone()), snap);
        assert_eq!(snapshot().providers()[0].name, "amwall");
    }
}
