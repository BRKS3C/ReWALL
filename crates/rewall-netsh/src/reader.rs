//! Del árbol XML de `netsh wfp show state` al modelo.
//!
//! ```text
//! <wfpstate>
//!   <timeStamp/>                 (no se usa)
//!   <layers><item>
//!       <layer>  layerKey, displayData, flags, field, defaultSubLayerKey, layerId
//!       <callouts>                (no se usan)
//!       <filters><item>  filterKey, displayData, flags, providerKey, providerData,
//!                        layerKey, subLayerKey, weight, filterCondition, action,
//!                        rawContext | providerContextKey, reserved, filterId,
//!                        effectiveWeight
//!   <providers><item>  providerKey, displayData, flags, providerData, serviceName
//!   <providerContexts>            (no se usan)
//!   <subLayers><item>  subLayerKey, displayData, flags, providerKey, providerData, weight
//!   …                             (sessions, aleConnectedEndpoints…: no se usan)
//! ```

use rewall_model::flags::{FILTER_FLAGS, FlagTable, PROVIDER_FLAGS, SUBLAYER_FLAGS};
use rewall_model::{
    ActionType, Condition, Filter, FilterAction, Flags, Key, LayerInfo, MatchType, Provider,
    RequestedWeight, SnapshotParts, SubLayer, WfpSnapshot,
};
use roxmltree::{Document, Node, ParsingOptions};

use crate::error::{XmlError, shorten};
use crate::node::{
    Ctx, child, data_text, elements, invalid, items, line, optional_text, parse_uint,
    parse_uint_as, required, required_text, text,
};
use crate::scan::{self, MAX_NODES};
use crate::value::read_value;
use crate::{NetshError, Place};

/// Nombre de la raíz de `netsh wfp show state`.
const ROOT: &str = "wfpstate";

/// Tope de bytes de una clave. netsh escribe un GUID (38) o el nombre de una constante (49 el más
/// largo de las copias medidas); una clave enorme se copiaría una vez por cada filtro (auditoría de
/// la fase 2, F-6791715b70 y F-325e2a0e76). La `subLayerKey` no se limita: cada filtro trae la suya
/// (no se multiplica) y, si no está en la foto, se recorta al imprimirla.
pub(crate) const MAX_KEY_BYTES: usize = 256;

pub(crate) fn read_document(xml: &str) -> Result<WfpSnapshot, NetshError> {
    // Antes de construir el árbol: lo que pasa de los topes ni se empieza a leer.
    scan::check(xml)?;
    let options = ParsingOptions {
        allow_dtd: false,
        // `scan::check` ya lo comprueba; esto es por si su cuenta se quedara corta.
        nodes_limit: MAX_NODES,
        ..ParsingOptions::default()
    };
    let doc = Document::parse_with_options(xml, options).map_err(|e| match e {
        roxmltree::Error::NodesLimitReached => NetshError::TooManyNodes { max: MAX_NODES },
        e => NetshError::Xml(XmlError::new(e)),
    })?;
    let root = doc.root_element();
    let found = root.tag_name().name();
    if found != ROOT {
        return Err(NetshError::WrongRoot {
            found: shorten(found),
        });
    }

    let mut parts = SnapshotParts::default();
    for section in elements(root) {
        match section.tag_name().name() {
            "providers" => {
                for item in items(section) {
                    parts.providers.push(read_provider(item)?);
                }
            }
            "subLayers" => {
                for item in items(section) {
                    parts.sublayers.push(read_sublayer(item)?);
                }
            }
            "layers" => {
                for item in items(section) {
                    read_layer_item(item, &mut parts)?;
                }
            }
            // timeStamp, providerContexts, sessions, aleConnectedEndpoints…
            _ => {}
        }
    }
    Ok(WfpSnapshot::new(parts))
}

fn read_provider(item: Node<'_, '_>) -> Result<Provider, NetshError> {
    let ctx = || Place::Provider { line: line(item) };
    let key = read_key(item, required_text(item, "providerKey", &ctx)?)?;
    let (name, description) = display_data(item);
    Ok(Provider {
        key,
        name,
        description,
        flags: read_flags(item, &PROVIDER_FLAGS),
        service_name: optional_text(item, "serviceName").map(str::to_owned),
    })
}

fn read_sublayer(item: Node<'_, '_>) -> Result<SubLayer, NetshError> {
    let key_text = required_text(item, "subLayerKey", &|| Place::SubLayer {
        key: None,
        line: line(item),
    })?;
    let ctx = || Place::SubLayer {
        key: Some(shorten(key_text)),
        line: line(item),
    };
    let weight_text = required_text(item, "weight", &ctx)?;
    let weight =
        parse_uint_as(weight_text).ok_or_else(|| invalid(&ctx, "weight", weight_text, 16))?;
    let (name, description) = display_data(item);
    Ok(SubLayer {
        key: Key::parse(key_text),
        name,
        description,
        flags: read_flags(item, &SUBLAYER_FLAGS),
        provider_key: read_optional_key(item, "providerKey")?,
        weight,
    })
}

/// Un `<item>` de `<layers>`: la capa y sus filtros.
fn read_layer_item(item: Node<'_, '_>, parts: &mut SnapshotParts) -> Result<(), NetshError> {
    let layer = required(item, "layer", &|| Place::Layer {
        key: None,
        line: line(item),
    })?;
    let key_text = required_text(layer, "layerKey", &|| Place::Layer {
        key: None,
        line: line(layer),
    })?;
    let ctx = || Place::Layer {
        key: Some(shorten(key_text)),
        line: line(layer),
    };
    let id_text = required_text(layer, "layerId", &ctx)?;
    let layer_id = parse_uint_as(id_text).ok_or_else(|| invalid(&ctx, "layerId", id_text, 16))?;
    let key = read_key(layer, key_text)?;
    let (name, _) = display_data(layer);
    parts.layers.push(LayerInfo {
        key: key.clone(),
        layer_id,
        name,
    });

    if let Some(filters) = child(item, "filters") {
        for filter in items(filters) {
            parts.filters.push(read_filter(filter, &key)?);
        }
    }
    Ok(())
}

/// Un filtro. `layer_key` es la capa en la que aparece, por si el filtro no trae la suya.
fn read_filter(item: Node<'_, '_>, layer_key: &Key) -> Result<Filter, NetshError> {
    let no_id = || Place::Filter {
        id: None,
        line: line(item),
    };
    let id_text = required_text(item, "filterId", &no_id)?;
    let filter_id = parse_uint(id_text).ok_or_else(|| invalid(&no_id, "filterId", id_text, 64))?;
    let ctx = || Place::Filter {
        id: Some(filter_id),
        line: line(item),
    };
    let ctx: Ctx<'_> = &ctx;

    let key = read_key(item, required_text(item, "filterKey", ctx)?)?;
    let (name, description) = display_data(item);
    let layer_key = match optional_text(item, "layerKey") {
        Some(text) => read_key(item, text)?,
        None => layer_key.clone(),
    };
    let sublayer_key = Key::parse(required_text(item, "subLayerKey", ctx)?);
    let weight = read_weight(required(item, "weight", ctx)?, ctx)?;
    let effective_weight = read_effective_weight(required(item, "effectiveWeight", ctx)?, ctx)?;
    let action = read_action(required(item, "action", ctx)?, ctx)?;
    let conditions = match child(item, "filterCondition") {
        Some(list) => items(list)
            .map(|c| read_condition(c, ctx))
            .collect::<Result<Vec<_>, _>>()?,
        None => Vec::new(),
    };

    Ok(Filter {
        filter_id,
        key,
        name,
        description,
        flags: read_flags(item, &FILTER_FLAGS),
        provider_key: read_optional_key(item, "providerKey")?,
        layer_key,
        sublayer_key,
        weight,
        effective_weight,
        action,
        conditions,
    })
}

/// La clave `text`, leída de `node`. Una de más de [`MAX_KEY_BYTES`] se rechaza antes de copiarla.
fn read_key(node: Node<'_, '_>, text: &str) -> Result<Key, NetshError> {
    if text.len() > MAX_KEY_BYTES {
        return Err(NetshError::KeyTooLong {
            line: line(node),
            max: MAX_KEY_BYTES,
        });
    }
    Ok(Key::parse(text))
}

/// La clave del elemento `name` de `node`, si la trae.
fn read_optional_key(node: Node<'_, '_>, name: &'static str) -> Result<Option<Key>, NetshError> {
    optional_text(node, name)
        .map(|text| read_key(node, text))
        .transpose()
}

/// `<weight>`: `FWP_EMPTY` (lo calcula BFE), `FWP_UINT8` (rango) o `FWP_UINT64` (exacto).
fn read_weight(weight: Node<'_, '_>, ctx: Ctx<'_>) -> Result<RequestedWeight, NetshError> {
    let data_type = required_text(weight, "type", ctx)?;
    let raw = data_text(weight);
    Ok(match data_type {
        "FWP_EMPTY" => RequestedWeight::Auto,
        "FWP_UINT8" => RequestedWeight::Range(
            parse_uint_as(raw).ok_or_else(|| invalid(ctx, "weight", raw, 8))?,
        ),
        "FWP_UINT64" => {
            RequestedWeight::Exact(parse_uint(raw).ok_or_else(|| invalid(ctx, "weight", raw, 64))?)
        }
        other if raw.is_empty() => RequestedWeight::Unknown(other.to_owned()),
        other => RequestedWeight::Unknown(format!("{other} {raw}")),
    })
}

/// `<effectiveWeight>`: un `FWP_UINT64` que netsh escribe en decimal.
fn read_effective_weight(node: Node<'_, '_>, ctx: Ctx<'_>) -> Result<u64, NetshError> {
    let raw = data_text(node);
    parse_uint(raw).ok_or_else(|| invalid(ctx, "effectiveWeight", raw, 64))
}

/// `<action>`: el tipo y, en las de callout, la clave del callout, que netsh escribe en
/// `<filterType>` (el campo comparte la unión con `calloutKey` en `FWPM_ACTION0`).
fn read_action(action: Node<'_, '_>, ctx: Ctx<'_>) -> Result<FilterAction, NetshError> {
    let action_type = ActionType::from_name(required_text(action, "type", ctx)?);
    let callout = optional_text(action, "calloutKey").or_else(|| {
        action_type
            .is_callout()
            .then(|| optional_text(action, "filterType"))
            .flatten()
    });
    Ok(FilterAction {
        action_type,
        callout_key: callout.map(|text| read_key(action, text)).transpose()?,
    })
}

fn read_condition(item: Node<'_, '_>, filter_ctx: Ctx<'_>) -> Result<Condition, NetshError> {
    let ctx = || Place::Condition {
        filter: Box::new(filter_ctx()),
        line: line(item),
    };
    let field = read_key(item, required_text(item, "fieldKey", &ctx)?)?;
    let match_type = MatchType::from_name(required_text(item, "matchType", &ctx)?);
    let value = read_value(required(item, "conditionValue", &ctx)?, &ctx)?;
    Ok(Condition {
        field,
        match_type,
        value,
    })
}

/// Nombre y descripción de `<displayData>`; vacíos si faltan. Tal cual, sin recortar: netsh los
/// escribe en una línea, y algunos llevan espacios a los lados que la API de WFP también da (en
/// Windows 11, «Nivel MAC nativo de salida rápido »).
fn display_data(item: Node<'_, '_>) -> (String, String) {
    let data = child(item, "displayData");
    let get = |name| {
        data.and_then(|d| child(d, name))
            .and_then(|n| n.text())
            .unwrap_or("")
            .to_owned()
    };
    (get("name"), get("description"))
}

/// `<flags numItems="2"><item>FWPM_FILTER_FLAG_PERSISTENT</item>…</flags>` o `<flags/>`.
///
/// Los nombres que no están en la tabla se guardan en `Flags::unknown`. Los bits que netsh
/// no sabe nombrar los escribe en hexadecimal con 8 cifras (`00000020`): van a `Flags::bits`.
fn read_flags(node: Node<'_, '_>, table: &FlagTable) -> Flags {
    let Some(list) = child(node, "flags") else {
        return Flags::default();
    };
    let mut numeric = 0;
    let mut names = Vec::new();
    for name in items(list).map(text).filter(|t| !t.is_empty()) {
        match hex_bits(name) {
            Some(bits) => numeric |= bits,
            None => names.push(name),
        }
    }
    let mut flags = Flags::from_names(names, table);
    flags.bits |= numeric;
    flags
}

/// `00000020` (8 cifras) o `0x20`: bits sin nombre.
fn hex_bits(name: &str) -> Option<u32> {
    let (digits, prefixed) = match name.strip_prefix("0x").or_else(|| name.strip_prefix("0X")) {
        Some(digits) => (digits, true),
        None => (name, false),
    };
    let len_ok = if prefixed {
        (1..=8).contains(&digits.len())
    } else {
        digits.len() == 8
    };
    if len_ok && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        u32::from_str_radix(digits, 16).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_flag_names() {
        assert_eq!(hex_bits("00000020"), Some(0x20));
        assert_eq!(hex_bits("0x4000"), Some(0x4000));
        assert_eq!(hex_bits("0020"), None);
        assert_eq!(hex_bits("FWPM_FILTER_FLAG_PERSISTENT"), None);
        assert_eq!(hex_bits("DEADBEEF"), Some(0xDEAD_BEEF));
        assert_eq!(hex_bits("0x"), None);
    }
}
