//! Lector de `netsh wfp show state`: convierte una copia del estado de WFP en un
//! [`WfpSnapshot`] del modelo, sin administrador (requisito R07 de `PLANS.md`).
//!
//! - Acepta UTF-8 con y sin BOM y recorta la basura que netsh escribe tras el cierre de la
//!   raíz ([`trim_document`]).
//! - Lee proveedores, subcapas, capas (con su `layerId`) y filtros completos. Las demás
//!   secciones (`providerContexts`, `sessions`, `aleConnectedEndpoints`…) se ignoran.
//! - Lo que el modelo no conoce se guarda como desconocido y nunca hace fallar la lectura:
//!   claves (`Key::Unknown`), flags (`Flags::unknown`), acciones, comparaciones y tipos o
//!   valores de condición que no se pueden interpretar (`ConditionValue::Unknown`, con su
//!   texto).
//! - Falla, diciendo qué elemento y en qué línea, si falta algo imprescindible (la clave de
//!   un objeto; el `filterId`, los pesos o la acción de un filtro; el `layerId` de una capa;
//!   el peso de una subcapa) o si no es un número válido.
//! - Rechaza las DTD, los archivos de más de [`MAX_STATE_BYTES`] y, antes de analizarlas, las
//!   copias con muchos más nodos de los que escribe netsh (`scan`).
//!
//! Formato de netsh: `SKILLS.md`, "Leer una copia de `netsh wfp show state`".

#![forbid(unsafe_code)]

mod error;
mod node;
mod reader;
mod scan;
mod trim;
mod value;

use std::fs::File;
use std::io::Read;
use std::path::Path;

pub use error::{NetshError, Place, XmlError};
use rewall_model::WfpSnapshot;
pub use trim::trim_document;

/// Tamaño máximo de una copia: 256 MiB, unas 90 veces la del caso amwall (2,9 MB). Lo que
/// pase de ahí no es un `show state` normal y leerlo gastaría varios GB de memoria.
pub const MAX_STATE_BYTES: u64 = 256 * 1024 * 1024;

/// Lee un archivo de `netsh wfp show state`.
///
/// Lo abre con `File::open`, que sigue los enlaces (también hasta una ruta de red) y espera al
/// dueño de un oplock: solo para rutas de confianza, como los fixtures y los ejemplos. La CLI
/// lee la copia de `--state` con `rewall_sys::read_local_file` y le pasa los bytes a
/// [`parse_state`] (prompt 14c4, hallazgo `X-e3ce282cb3`).
pub fn read_state_file(path: impl AsRef<Path>) -> Result<WfpSnapshot, NetshError> {
    let path = path.as_ref();
    let io = |source| NetshError::Io {
        path: path.to_owned(),
        source,
    };
    let file = File::open(path).map_err(io)?;
    let size = file.metadata().map_err(io)?.len();
    check_size(size)?;
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    // Por si el archivo crece mientras se lee: nunca más de un byte por encima del máximo.
    file.take(MAX_STATE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    parse_state(&bytes)
}

/// Lee los bytes de una copia de `netsh wfp show state` (UTF-8, con o sin BOM, con o sin
/// basura tras la raíz).
pub fn parse_state(bytes: &[u8]) -> Result<WfpSnapshot, NetshError> {
    check_size(u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
    let range = trim::document_range(bytes)?;
    let xml = std::str::from_utf8(&bytes[range.clone()]).map_err(|e| NetshError::NotUtf8 {
        offset: range.start + e.valid_up_to(),
    })?;
    reader::read_document(xml)
}

/// Como [`parse_state`], desde un texto.
pub fn parse_state_str(xml: &str) -> Result<WfpSnapshot, NetshError> {
    parse_state(xml.as_bytes())
}

fn check_size(size: u64) -> Result<(), NetshError> {
    if size > MAX_STATE_BYTES {
        Err(NetshError::TooLarge {
            size,
            max: MAX_STATE_BYTES,
        })
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use rewall_model::flags::{filter, provider, sublayer};
    use rewall_model::{
        ActionStrength, ActionType, ConditionValue, Guid, Key, Lang, MatchType, RequestedWeight,
        wellknown,
    };

    use super::*;

    const AMWALL_PROVIDER: &str = "{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}";
    const AMWALL_SUBLAYER: &str = "{af715b16-1777-40d4-a7ca-3ed388fa5201}";

    /// Un `show state` pequeño con la forma real: una capa con un filtro de cada tipo, un
    /// proveedor, una subcapa y secciones que el lector debe saltar.
    fn sample(filters: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<wfpstate>
	<timeStamp>2026-12-18T16:56:54.115Z</timeStamp>
	<layers numItems="2">
		<item>
			<layer>
				<layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey>
				<displayData><name>ALE Connect v4 Layer</name><description/></displayData>
				<flags numItems="1"><item>FWPM_LAYER_FLAG_KERNEL</item></flags>
				<field numItems="0"/>
				<defaultSubLayerKey>FWPM_SUBLAYER_UNIVERSAL</defaultSubLayerKey>
				<layerId>48</layerId>
			</layer>
			<callouts/>
			<filters numItems="1">{filters}</filters>
		</item>
		<item>
			<layer>
				<layerKey>{{11111111-2222-3333-4444-555555555555}}</layerKey>
				<displayData><name>Capa del futuro</name><description/></displayData>
				<flags/>
				<layerId>999</layerId>
			</layer>
			<callouts/>
			<filters/>
		</item>
	</layers>
	<providers numItems="1">
		<item>
			<providerKey>{AMWALL_PROVIDER}</providerKey>
			<displayData>
				<name>amwall</name>
				<description>Rust port of simplewall — Windows Filtering Platform firewall</description>
			</displayData>
			<flags numItems="2">
				<item>FWPM_PROVIDER_FLAG_PERSISTENT</item>
				<item>FWPM_PROVIDER_FLAG_DEL_FUTURO</item>
			</flags>
			<providerData/>
			<serviceName/>
		</item>
	</providers>
	<providerContexts numItems="1"><item><providerContextKey>{{0}}</providerContextKey></item></providerContexts>
	<subLayers numItems="1">
		<item>
			<subLayerKey>{AMWALL_SUBLAYER}</subLayerKey>
			<displayData><name>amwall sublayer</name><description/></displayData>
			<flags numItems="1"><item>FWPM_SUBLAYER_FLAG_PERSISTENT</item></flags>
			<providerKey>{AMWALL_PROVIDER}</providerKey>
			<providerData/>
			<weight>65534</weight>
		</item>
	</subLayers>
	<sessions numItems="1"><item><sid>S-1-5-21-1-2-3-1000</sid></item></sessions>
</wfpstate>
"#
        )
    }

    /// El `amwall default-catch-all` del fixture, tal como lo escribe netsh, pero sin
    /// `providerKey` (el caso que `effective_provider` debe resolver) y con el flag
    /// `HAS_FILTER_ORIGIN` de Windows 11 (el bit 0x1000, que el SDK llama `RESERVED0`).
    const CATCH_ALL: &str = r#"
				<item>
					<filterKey>{bf69460a-a97b-4bda-b915-906bb00d41a7}</filterKey>
					<displayData>
						<name>amwall default-catch-all</name>
						<description>amwall: catch-all at lowest weight (action per Block toggles)</description>
					</displayData>
					<flags numItems="3">
						<item>FWPM_FILTER_FLAG_PERSISTENT</item>
						<item>FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT</item>
						<item>FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN</item>
					</flags>
					<providerData/>
					<layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey>
					<subLayerKey>{af715b16-1777-40d4-a7ca-3ed388fa5201}</subLayerKey>
					<weight>
						<type>FWP_UINT8</type>
						<uint8>8</uint8>
					</weight>
					<filterCondition/>
					<action>
						<type>FWP_ACTION_BLOCK</type>
						<filterType/>
					</action>
					<rawContext>0</rawContext>
					<reserved/>
					<filterId>90255</filterId>
					<effectiveWeight>
						<type>FWP_UINT64</type>
						<uint64>9223372036854775808</uint64>
					</effectiveWeight>
				</item>"#;

    /// Un filtro mínimo con lo que se le pase como cuerpo (sin `filterId`).
    fn filter_xml(id: &str, body: &str) -> String {
        format!(
            "<item><filterKey>{{00000000-0000-0000-0000-000000000001}}</filterKey>\
             <subLayerKey>FWPM_SUBLAYER_UNIVERSAL</subLayerKey>\
             <weight><type>FWP_EMPTY</type></weight>\
             <action><type>FWP_ACTION_PERMIT</type><filterType/></action>\
             <effectiveWeight><type>FWP_UINT64</type><uint64>1</uint64></effectiveWeight>\
             {id}{body}</item>"
        )
    }

    fn parse(xml: &str) -> WfpSnapshot {
        parse_state_str(xml).unwrap()
    }

    /// Los nombres y descripciones se guardan tal cual, con sus espacios: Windows 11 tiene una
    /// capa que se llama «Nivel MAC nativo de salida rápido » (con un espacio al final) y la API
    /// de WFP la da así (test de administrador `snapshot_coincide_con_netsh_wfp_show_state`).
    #[test]
    fn names_keep_their_spaces() {
        let body = "<displayData><name>Nivel MAC nativo de salida rápido </name>\
                    <description>  con espacios  </description></displayData>";
        let snap = parse(&sample(&filter_xml("<filterId>7</filterId>", body)));
        let f = snap.filter_by_id(7).unwrap();
        assert_eq!(f.name, "Nivel MAC nativo de salida rápido ");
        assert_eq!(f.description, "  con espacios  ");
    }

    #[test]
    fn reads_every_section() {
        let snap = parse(&sample(CATCH_ALL));
        assert_eq!(snap.providers().len(), 1);
        assert_eq!(snap.sublayers().len(), 1);
        assert_eq!(snap.layers().len(), 2);
        assert_eq!(snap.filters().len(), 1);

        let layer = snap.layer_by_id(48).unwrap();
        assert_eq!(layer.key, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        assert_eq!(layer.name, "ALE Connect v4 Layer");
        let future = snap.layer_by_id(999).unwrap();
        assert_eq!(future.key.name(), None);
        assert!(future.key.guid().is_some());

        let amwall: Key = Key::parse(AMWALL_PROVIDER);
        let p = snap.provider(&amwall).unwrap();
        assert_eq!(p.name, "amwall");
        assert!(p.description.starts_with("Rust port of simplewall"));
        assert_eq!(p.service_name, None);

        let s = snap.sublayer(&Key::parse(AMWALL_SUBLAYER)).unwrap();
        assert_eq!(s.weight, 0xFFFE);
        assert_eq!(s.provider_key.as_ref(), Some(&amwall));
        assert_eq!(s.flags.bits, sublayer::PERSISTENT);
    }

    #[test]
    fn reads_a_whole_filter() {
        let snap = parse(&sample(CATCH_ALL));
        let f = snap.filter_by_id(90255).unwrap();
        assert_eq!(f.key, Key::parse("{bf69460a-a97b-4bda-b915-906bb00d41a7}"));
        assert_eq!(f.name, "amwall default-catch-all");
        assert!(f.description.starts_with("amwall: catch-all"));
        assert_eq!(
            f.flags.bits,
            filter::PERSISTENT | filter::CLEAR_ACTION_RIGHT | filter::HAS_FILTER_ORIGIN
        );
        assert!(f.flags.unknown.is_empty(), "{:?}", f.flags.unknown);
        assert_eq!(f.provider_key, None);
        assert_eq!(f.layer_key, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        assert_eq!(f.sublayer_key, Key::parse(AMWALL_SUBLAYER));
        assert_eq!(f.weight, RequestedWeight::Range(8));
        assert_eq!(f.effective_weight, 0x8000_0000_0000_0000);
        assert_eq!(f.weight_range(), 8);
        assert_eq!(f.action.action_type, ActionType::Block);
        assert_eq!(f.action.callout_key, None);
        assert_eq!(f.action_strength(), Some(ActionStrength::HardBlock));
        assert!(f.conditions.is_empty());
    }

    #[test]
    fn effective_provider_from_sublayer() {
        let snap = parse(&sample(CATCH_ALL));
        let f = snap.filter_by_id(90255).unwrap();
        assert_eq!(f.provider_key, None);
        let provider = snap.effective_provider(f).unwrap();
        assert_eq!(snap.provider(provider).unwrap().name, "amwall");
    }

    #[test]
    fn accepts_bom_and_trailing_garbage() {
        let xml = sample(CATCH_ALL);
        let plain = parse(&xml);

        let mut with_bom = b"\xEF\xBB\xBF".to_vec();
        with_bom.extend_from_slice(xml.as_bytes());
        assert_eq!(parse_state(&with_bom).unwrap(), plain);

        // La basura real: otro elemento raíz, con CRLF, y aquí además bytes que no son UTF-8.
        let mut with_garbage = with_bom.clone();
        with_garbage.extend_from_slice(
            b"<firewallState>\r\n\t<dynamicKeywordAddresses/>\r\n</firewallState>\r\n\xFF",
        );
        assert_eq!(parse_state(&with_garbage).unwrap(), plain);
        // Sin recortar, roxmltree lo rechaza: la basura de verdad estorba.
        let garbage_str = format!("{xml}<firewallState/>");
        assert!(roxmltree::Document::parse(&garbage_str).is_err());
        assert_eq!(parse(&garbage_str), plain);
    }

    #[test]
    fn unknown_names_are_kept() {
        let body = "<flags numItems=\"3\"><item>FWPM_FILTER_FLAG_INDEXED</item>\
                    <item>FWPM_FILTER_FLAG_DEL_FUTURO</item><item>00008000</item></flags>\
                    <layerKey>FWPM_LAYER_DEL_FUTURO</layerKey>\
                    <filterCondition numItems=\"1\"><item>\
                    <fieldKey>FWPM_CONDITION_DEL_FUTURO</fieldKey>\
                    <matchType>FWP_MATCH_DEL_FUTURO</matchType>\
                    <conditionValue><type>FWP_TIPO_NUEVO</type><nuevo>x</nuevo></conditionValue>\
                    </item></filterCondition>";
        let xml = sample(&filter_xml("<filterId>7</filterId>", body))
            .replace("FWP_ACTION_PERMIT", "FWP_ACTION_DEL_FUTURO");
        let snap = parse(&xml);
        let f = snap.filter_by_id(7).unwrap();
        assert_eq!(f.flags.bits, filter::INDEXED | 0x8000);
        assert_eq!(f.flags.unknown, ["FWPM_FILTER_FLAG_DEL_FUTURO"]);
        assert_eq!(
            f.flags.describe(&rewall_model::flags::FILTER_FLAGS),
            "INDEXED|0x8000|DEL_FUTURO"
        );
        assert_eq!(f.layer_key, Key::Unknown("FWPM_LAYER_DEL_FUTURO".into()));
        assert_eq!(
            f.action.action_type,
            ActionType::Unknown("FWP_ACTION_DEL_FUTURO".into())
        );
        assert_eq!(f.action_strength(), None);
        let c = &f.conditions[0];
        assert_eq!(c.field, Key::Unknown("FWPM_CONDITION_DEL_FUTURO".into()));
        assert_eq!(
            c.match_type,
            MatchType::Unknown("FWP_MATCH_DEL_FUTURO".into())
        );
        assert_eq!(
            c.value,
            ConditionValue::Unknown {
                data_type: "FWP_TIPO_NUEVO".into(),
                raw: "x".into()
            }
        );

        let p = &snap.providers()[0];
        assert_eq!(p.flags.bits, provider::PERSISTENT);
        assert_eq!(p.flags.unknown, ["FWPM_PROVIDER_FLAG_DEL_FUTURO"]);
    }

    #[test]
    fn conditions_and_their_values() {
        let body = "<filterCondition numItems=\"3\">\
            <item><fieldKey>FWPM_CONDITION_ALE_APP_ID</fieldKey><matchType>FWP_MATCH_EQUAL</matchType>\
            <conditionValue><type>FWP_BYTE_BLOB_TYPE</type><byteBlob><data>78002e00650078006500000000</data>\
            <asString>x.exe</asString></byteBlob></conditionValue></item>\
            <item><fieldKey>FWPM_CONDITION_IP_REMOTE_PORT</fieldKey><matchType>FWP_MATCH_RANGE</matchType>\
            <conditionValue><type>FWP_RANGE_TYPE</type><rangeValue>\
            <valueLow><type>FWP_UINT16</type><uint16>0</uint16></valueLow>\
            <valueHigh><type>FWP_UINT16</type><uint16>3</uint16></valueHigh>\
            </rangeValue></conditionValue></item>\
            <item><fieldKey>FWPM_CONDITION_IP_LOCAL_ADDRESS</fieldKey><matchType>FWP_MATCH_EQUAL</matchType>\
            <conditionValue><type>FWP_V4_ADDR_MASK</type><v4AddrMask><addr>0.0.0.0</addr>\
            <mask>255.0.0.0</mask></v4AddrMask></conditionValue></item>\
            </filterCondition>";
        let snap = parse(&sample(&filter_xml("<filterId>8</filterId>", body)));
        let f = snap.filter_by_id(8).unwrap();
        assert_eq!(f.conditions.len(), 3);
        assert_eq!(f.conditions[0].field, wellknown::FWPM_CONDITION_ALE_APP_ID);
        assert_eq!(f.conditions[0].match_type, MatchType::Equal);
        assert_eq!(
            f.conditions[0].value.blob_as_utf16().as_deref(),
            Some("x.exe")
        );
        assert_eq!(f.conditions[1].match_type, MatchType::Range);
        assert!(matches!(
            f.conditions[1].value,
            ConditionValue::Range { .. }
        ));
        assert!(matches!(
            f.conditions[2].value,
            ConditionValue::V4AddrMask { .. }
        ));
        // Sin `layerKey` propio, el filtro se queda con la capa en la que aparece.
        assert_eq!(f.layer_key, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
        assert_eq!(f.weight, RequestedWeight::Auto);
    }

    #[test]
    fn weights_and_callouts() {
        let exact = filter_xml("<filterId>9</filterId>", "")
            .replace(
                "<weight><type>FWP_EMPTY</type></weight>",
                "<weight><type>FWP_UINT64</type><uint64>18446744073709551615</uint64></weight>",
            )
            .replace(
                "<action><type>FWP_ACTION_PERMIT</type><filterType/></action>",
                "<action><type>FWP_ACTION_CALLOUT_TERMINATING</type>\
                 <filterType>FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP</filterType></action>",
            );
        let odd = filter_xml("<filterId>10</filterId>", "").replace(
            "<weight><type>FWP_EMPTY</type></weight>",
            "<weight><type>FWP_UINT32</type><uint32>5</uint32></weight>",
        );
        let snap = parse(&sample(&format!("{exact}{odd}")));
        let f = snap.filter_by_id(9).unwrap();
        assert_eq!(f.weight, RequestedWeight::Exact(u64::MAX));
        assert_eq!(f.action.action_type, ActionType::CalloutTerminating);
        assert_eq!(
            f.action.callout_key,
            Some(Key::parse(
                "FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP"
            ))
        );
        assert_eq!(f.action_strength(), Some(ActionStrength::Callout));
        let g = snap.filter_by_id(10).unwrap();
        assert_eq!(g.weight, RequestedWeight::Unknown("FWP_UINT32 5".into()));
    }

    fn error(xml: &str) -> NetshError {
        parse_state_str(xml).unwrap_err()
    }

    #[test]
    fn errors_say_which_element_failed() {
        // Sin filterId: dice que es un filtro y en qué línea empieza.
        let xml = sample(&filter_xml("", ""));
        let err = error(&xml);
        let line = xml
            .lines()
            .position(|l| l.contains("<filters numItems"))
            .unwrap()
            + 1;
        assert!(
            matches!(&err, NetshError::Missing { element: "filterId", context }
                if context.text(Lang::Es) == format!("filtro (línea {line})")),
            "{err}"
        );

        // Peso efectivo que no es un número: ya con el filterId en el contexto.
        let bad = filter_xml("<filterId>11</filterId>", "")
            .replace("<uint64>1</uint64>", "<uint64>mucho</uint64>");
        let err = error(&sample(&bad));
        assert!(
            matches!(&err, NetshError::Invalid { element: "effectiveWeight", context, value, .. }
                if context.text(Lang::Es).starts_with("filtro 11 (línea ") && value == "mucho"),
            "{err}"
        );

        // Peso de rango que no cabe en 8 bits.
        let bad = filter_xml("<filterId>12</filterId>", "").replace(
            "<weight><type>FWP_EMPTY</type></weight>",
            "<weight><type>FWP_UINT8</type><uint8>300</uint8></weight>",
        );
        assert!(matches!(
            error(&sample(&bad)),
            NetshError::Invalid {
                element: "weight",
                ..
            }
        ));

        // Subcapa con un peso de más de 16 bits.
        let err =
            error(&sample(CATCH_ALL).replace("<weight>65534</weight>", "<weight>70000</weight>"));
        assert!(
            matches!(&err, NetshError::Invalid { element: "weight", context, .. }
                if context.text(Lang::Es).starts_with(&format!("subcapa {AMWALL_SUBLAYER} (línea "))),
            "{err}"
        );

        // Capa sin layerId.
        let err = error(&sample(CATCH_ALL).replace("<layerId>48</layerId>", ""));
        assert!(
            matches!(&err, NetshError::Missing { element: "layerId", context }
                if context.text(Lang::Es).starts_with("capa FWPM_LAYER_ALE_AUTH_CONNECT_V4 (línea ")),
            "{err}"
        );

        // Condición sin conditionValue: dice el filtro y la línea de la condición.
        let body = "<filterCondition numItems=\"1\"><item><fieldKey>FWPM_CONDITION_FLAGS</fieldKey>\
                    <matchType>FWP_MATCH_EQUAL</matchType></item></filterCondition>";
        let err = error(&sample(&filter_xml("<filterId>13</filterId>", body)));
        assert!(
            matches!(&err, NetshError::Missing { element: "conditionValue", context }
                if context.text(Lang::Es).starts_with("filtro 13 (línea ") && context.text(Lang::Es).contains("condición")),
            "{err}"
        );
    }

    #[test]
    fn rejects_what_is_not_a_show_state() {
        assert!(matches!(
            error("<wfpdiag><filters/></wfpdiag>"),
            NetshError::WrongRoot { found } if found == "wfpdiag"
        ));
        assert!(matches!(
            error("<wfpstate><a></wfpstate>"),
            NetshError::Xml(_)
        ));
        assert!(matches!(error(""), NetshError::NoRoot));
        assert!(matches!(
            error("<!DOCTYPE wfpstate [<!ENTITY a \"b\">]><wfpstate>&a;</wfpstate>"),
            NetshError::Dtd
        ));
        assert!(matches!(
            parse_state(b"<wfpstate>\xC3\x28</wfpstate>"),
            Err(NetshError::NotUtf8 { offset: 10 })
        ));
        // Una raíz vacía es una foto vacía.
        assert_eq!(parse("<wfpstate/>").filters().len(), 0);
    }

    #[test]
    fn huge_names_are_shortened_in_errors() {
        let long = "x".repeat(10_000);
        let NetshError::WrongRoot { found } = error(&format!("<{long}/>")) else {
            panic!("esperaba WrongRoot");
        };
        assert!(found.chars().count() <= 65, "{} caracteres", found.len());
        let NetshError::UnclosedRoot { root } = error(&format!("<{long}>")) else {
            panic!("esperaba UnclosedRoot");
        };
        assert!(root.chars().count() <= 65);
        let xml = sample(CATCH_ALL)
            .replace(AMWALL_SUBLAYER, &long)
            .replace("<weight>65534</weight>", "<weight>x</weight>");
        let NetshError::Invalid { context, .. } = error(&xml) else {
            panic!("esperaba Invalid");
        };
        let context = context.text(Lang::Es);
        assert!(context.chars().count() < 120, "{context}");
    }

    /// Auditoría de la fase 1, `F-6244f84f28` y `F-4c98b15fdb`: los errores de `roxmltree`
    /// traen nombres del archivo enteros (I5).
    #[test]
    fn xml_errors_shorten_names_from_the_file() {
        let long = "x".repeat(10_000);
        let cases = [
            // UnexpectedCloseTag: los dos nombres.
            format!("<wfpstate><{long}></{long}y></wfpstate>"),
            // UnknownNamespace: el prefijo.
            format!("<wfpstate><{long}:a/></wfpstate>"),
            // DuplicatedAttribute: el nombre del atributo.
            format!("<wfpstate><a {long}=\"1\" {long}=\"2\"/></wfpstate>"),
            // UnknownEntityReference: el nombre de la entidad.
            format!("<wfpstate>&{long};</wfpstate>"),
        ];
        for xml in cases {
            let err = error(&xml);
            assert!(matches!(err, NetshError::Xml(_)), "{err}");
            let message = err.to_string();
            assert!(
                message.chars().count() < 300,
                "{} caracteres: {}…",
                message.chars().count(),
                message.chars().take(80).collect::<String>()
            );
            assert!(message.contains('…'), "{message}");
        }
    }

    /// Auditoría de la fase 1, `F-4b4e80e053` y `F-3374329d17`: una copia de menos de
    /// [`MAX_STATE_BYTES`] hecha de elementos mínimos creaba decenas de millones de nodos
    /// (varios GB). Con un nodo más que el tope, se rechaza.
    #[test]
    fn too_many_nodes_are_rejected() {
        // El documento, más dos nodos (un elemento y un texto) por cada `<a/>x`.
        let pairs = usize::try_from(scan::MAX_NODES / 2).unwrap();
        let mut xml = String::with_capacity(pairs * 5 + 32);
        xml.push_str("<wfpstate>");
        xml.push_str(&"<a/>x".repeat(pairs));
        xml.push_str("</wfpstate>");
        assert!(xml.len() < 64 * 1024 * 1024, "{} bytes", xml.len());
        assert!(matches!(
            error(&xml),
            NetshError::TooManyNodes { max } if max == scan::MAX_NODES
        ));
    }

    /// Auditoría de la fase 1, `X-1bca15e907` (y `X-05877420ca`): roxmltree compara cada
    /// declaración `xmlns` con las anteriores de la misma etiqueta (coste cuadrático), y netsh
    /// no declara espacios de nombres. Se rechazan antes de analizar.
    #[test]
    fn namespaces_are_rejected() {
        let many: String = (0..200).map(|i| format!(" xmlns:p{i}=\"u\"")).collect();
        let cases = [
            "<wfpstate xmlns=\"urn:x\"/>".to_owned(),
            "<wfpstate>\n<a xmlns:b=\"urn:x\"/></wfpstate>".to_owned(),
            format!("<wfpstate>\n\n<a{many}/></wfpstate>"),
        ];
        let lines = [1, 2, 3];
        for (xml, line) in cases.iter().zip(lines) {
            let err = error(xml);
            assert!(
                matches!(err, NetshError::Namespace { line: l } if l == line),
                "{err}"
            );
        }
        // Dentro de un valor o de un texto no es una declaración.
        parse("<wfpstate><a b=\"xmlns:c\">xmlns</a></wfpstate>");
    }

    /// Auditoría de la fase 1, `X-68fa1faa26`: roxmltree compara cada atributo con los
    /// anteriores de la misma etiqueta (hasta 65 535). netsh escribe como mucho uno.
    #[test]
    fn too_many_attributes_in_a_tag_are_rejected() {
        let attributes = |n: usize| -> String { (0..n).map(|i| format!(" a{i}='='")).collect() };
        let max = scan::MAX_ATTRIBUTES;
        parse(&format!("<wfpstate{}/>", attributes(max)));
        let err = error(&format!(
            "<wfpstate>\n<b{}/></wfpstate>",
            attributes(max + 1)
        ));
        assert!(
            matches!(err, NetshError::TooManyAttributes { line: 2, max: m } if m == max),
            "{err}"
        );
    }

    /// Hallazgo nuevo del prompt 14c3: antes de analizar, roxmltree reserva sitio para un
    /// atributo por cada `=` del texto (hasta uno cada 5 bytes), también los de los textos.
    /// Con 64 MiB de `=` el pico de memoria comprometida subía unos 800 MB; con 256 MiB, unos
    /// 3 GB. Con uno más que el tope, se rechaza.
    #[test]
    fn too_many_equals_signs_are_rejected() {
        let max = scan::MAX_EQUALS_SIGNS;
        let xml = format!("<wfpstate>{}</wfpstate>", "=".repeat(max + 1));
        assert!(matches!(
            error(&xml),
            NetshError::TooManyEqualsSigns { max: m } if m == max
        ));
        parse(&format!("<wfpstate>{}</wfpstate>", "=".repeat(max)));
    }

    /// Auditoría de la fase 2, `F-6791715b70`: cada filtro sin `layerKey` copiaba entera la
    /// clave de su capa, así que una clave enorme multiplicada por muchos filtros agotaba la
    /// memoria. netsh escribe un GUID o el nombre de una constante.
    #[test]
    fn una_clave_de_capa_enorme_se_rechaza() {
        let filters: String = (1..=50)
            .map(|i| filter_xml(&format!("<filterId>{i}</filterId>"), ""))
            .collect();
        let xml = |key: String| {
            sample(&filters).replace(
                "<layerKey>FWPM_LAYER_ALE_AUTH_CONNECT_V4</layerKey>",
                &format!("<layerKey>{key}</layerKey>"),
            )
        };
        let max = reader::MAX_KEY_BYTES;
        parse(&xml("x".repeat(max)));
        let err = parse_state_str(&xml("x".repeat(max + 1))).unwrap_err();
        assert!(
            matches!(err, NetshError::KeyTooLong { max: m, .. } if m == max),
            "{err}"
        );
    }

    /// Auditoría de la fase 2, `F-325e2a0e76`: la `providerKey` de una subcapa se hereda en cada
    /// filtro que no trae la suya, y se copiaba una vez por cada uno: ninguna clave que se copie
    /// puede ser enorme (la `subLayerKey` no se multiplica: cada filtro trae la suya).
    #[test]
    fn ninguna_clave_que_se_copia_puede_ser_enorme() {
        let long = "x".repeat(reader::MAX_KEY_BYTES + 1);
        let filter = filter_xml("<filterId>7</filterId>", "");
        let good = sample(&filter);
        let sublayer_provider = format!(
            "<providerKey>{AMWALL_PROVIDER}</providerKey>\n\t\t\t<providerData/>\n\t\t\t<weight>"
        );
        assert_eq!(good.matches(&sublayer_provider).count(), 1);
        let cases = [
            good.replace(
                &sublayer_provider,
                &format!("<providerKey>{long}</providerKey><weight>"),
            ),
            good.replace(AMWALL_PROVIDER, &long),
            sample(&filter.replace("{00000000-0000-0000-0000-000000000001}", &long)),
            sample(&filter_xml(
                "<filterId>7</filterId>",
                &format!("<providerKey>{long}</providerKey>"),
            )),
            sample(&filter_xml(
                "<filterId>7</filterId>",
                &format!("<layerKey>{long}</layerKey>"),
            )),
            sample(&filter.replace(
                "<action>",
                &format!(
                    "<filterCondition><item><fieldKey>{long}</fieldKey><matchType>FWP_MATCH_EQUAL\
                     </matchType><conditionValue><type>FWP_UINT16</type><uint16>1</uint16>\
                     </conditionValue></item></filterCondition><action>"
                ),
            )),
            sample(&filter.replace(
                "<type>FWP_ACTION_PERMIT</type><filterType/>",
                &format!("<type>FWP_ACTION_CALLOUT_UNKNOWN</type><calloutKey>{long}</calloutKey>"),
            )),
        ];
        for (i, xml) in cases.iter().enumerate() {
            let err = parse_state_str(xml).map(|_| ()).unwrap_err();
            assert!(
                matches!(err, NetshError::KeyTooLong { .. }),
                "caso {i}: {err}"
            );
        }
    }

    /// Auditoría de la fase 2, `F-42800e870d`: `roxmltree` entra en cada elemento hijo por
    /// recursión, así que un anidamiento muy hondo podría desbordar la pila. netsh anida como
    /// mucho una docena de niveles.
    #[test]
    fn too_deep_nesting_is_rejected() {
        let nested = |levels: usize| {
            format!(
                "<wfpstate>{}{}</wfpstate>",
                "<a>".repeat(levels - 1),
                "</a>".repeat(levels - 1)
            )
        };
        let max = scan::MAX_DEPTH;
        parse(&nested(max));
        for levels in [max + 1, 100_000] {
            let err = error(&nested(levels));
            assert!(
                matches!(err, NetshError::TooDeep { max: m, .. } if m == max),
                "{err}"
            );
        }
        // Los elementos vacíos y los comentarios no suben de nivel.
        parse(&format!(
            "<wfpstate>{}</wfpstate>",
            "<a/><!--<b>-->".repeat(max * 2)
        ));
    }

    /// Auditoría de la fase 2, `F-8325c7f489`: `roxmltree` junta los tramos CDATA contiguos en
    /// un solo texto, copiando cada vez lo acumulado (coste cuadrático), y netsh no escribe
    /// ninguno.
    #[test]
    fn too_many_cdata_sections_are_rejected() {
        let document = |n: usize| format!("<wfpstate>x{}</wfpstate>", "<![CDATA[y]]>".repeat(n));
        let max = scan::MAX_CDATA_SECTIONS;
        parse(&document(max));
        let err = error(&document(max + 1));
        assert!(
            matches!(err, NetshError::TooManyCdataSections { max: m } if m == max),
            "{err}"
        );
    }

    #[test]
    fn size_limit_and_io_errors() {
        assert!(check_size(MAX_STATE_BYTES).is_ok());
        assert!(matches!(
            check_size(MAX_STATE_BYTES + 1),
            Err(NetshError::TooLarge { .. })
        ));
        let missing = std::env::temp_dir().join("rewall-netsh-no-existe-7c1f.xml");
        let err = read_state_file(&missing).unwrap_err();
        assert!(matches!(&err, NetshError::Io { path, .. } if path == &missing));
        assert!(err.to_string().contains("rewall-netsh-no-existe-7c1f.xml"));
    }

    #[test]
    fn guid_keys_are_case_insensitive() {
        let xml = sample(CATCH_ALL).replace(AMWALL_SUBLAYER, &AMWALL_SUBLAYER.to_uppercase());
        let snap = parse(&xml);
        let guid: Guid = AMWALL_SUBLAYER.parse().unwrap();
        assert!(snap.sublayer(&Key::Guid(guid)).is_some());
        assert_eq!(snap.filter_by_id(90255).unwrap().sublayer_key, guid);
    }
}
