//! `rewall-netsh` sobre el caso real: el `netsh wfp show state` del 2026-12-18 con amwall
//! instalado (`tests/fixtures/wfp/2026-12-18-amwall/state.xml`). Los datos esperados salen de
//! `tests/fixtures/README.md`, "Datos del caso", y de `SKILLS.md`.

use std::collections::HashMap;
use std::sync::LazyLock;

use rewall_model::flags::{FILTER_FLAGS, filter};
use rewall_model::{
    ActionStrength, ActionType, ConditionValue, Filter, Guid, Key, MatchType, RequestedWeight,
    WfpSnapshot, layer, wellknown,
};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/fixtures/wfp/2026-12-18-amwall/state.xml"
);

const AMWALL_PROVIDER: &str = "{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}";
const AMWALL_SUBLAYER: &str = "{af715b16-1777-40d4-a7ca-3ed388fa5201}";

/// El fixture se lee una vez para todos los tests.
static SNAP: LazyLock<WfpSnapshot> =
    LazyLock::new(|| rewall_netsh::read_state_file(FIXTURE).expect("el fixture se lee"));

fn amwall_provider() -> Key {
    Key::Guid(AMWALL_PROVIDER.parse::<Guid>().expect("GUID válido"))
}

/// Los filtros de amwall: los que responden a su proveedor (el suyo o el de su subcapa).
fn amwall_filters() -> Vec<&'static Filter> {
    let snap: &'static WfpSnapshot = &SNAP;
    let amwall = amwall_provider();
    snap.filters()
        .iter()
        .filter(|f| snap.effective_provider(f) == Some(&amwall))
        .collect()
}

fn layer_name(f: &Filter) -> &'static str {
    layer::layer_name(&f.layer_key)
        .or_else(|| f.layer_key.guid().and_then(rewall_model::known_name))
        .unwrap_or("?")
}

#[test]
fn counts_of_the_whole_state() {
    assert_eq!(SNAP.providers().len(), 15);
    assert_eq!(SNAP.sublayers().len(), 21);
    assert_eq!(SNAP.layers().len(), 99);
    assert_eq!(SNAP.filters().len(), 1094);
    // Cada filterId y cada layerId aparecen una vez: los índices no pierden nada.
    for f in SNAP.filters() {
        assert_eq!(SNAP.filter_by_id(f.filter_id).map(|g| &g.key), Some(&f.key));
    }
    for l in SNAP.layers() {
        assert_eq!(SNAP.layer_by_id(l.layer_id).map(|m| &m.key), Some(&l.key));
    }
    let connect = SNAP.layer_by_id(48).expect("capa 48");
    assert_eq!(connect.key, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
}

#[test]
fn amwall_filters_by_layer() {
    let filters = amwall_filters();
    assert_eq!(filters.len(), 472);

    let mut by_layer: HashMap<&str, usize> = HashMap::new();
    for f in &filters {
        *by_layer.entry(layer_name(f)).or_default() += 1;
    }
    assert_eq!(by_layer["FWPM_LAYER_ALE_AUTH_CONNECT_V4"], 245);
    assert_eq!(by_layer["FWPM_LAYER_ALE_AUTH_CONNECT_V6"], 75);
    assert_eq!(by_layer["FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4"], 68);
    assert_eq!(by_layer["FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6"], 68);
    let ale = 245 + 75 + 68 + 68;
    // Los otros 16: IPFORWARD, *_ICMP_ERROR e INBOUND_TRANSPORT_*_DISCARD.
    let others: Vec<&&Filter> = filters
        .iter()
        .filter(|f| !layer_name(f).starts_with("FWPM_LAYER_ALE_AUTH_"))
        .collect();
    assert_eq!(others.len(), 472 - ale);
    assert_eq!(others.len(), 16);
    for f in &others {
        let name = layer_name(f);
        assert!(
            name.starts_with("FWPM_LAYER_IPFORWARD_")
                || name.contains("_ICMP_ERROR_")
                || (name.starts_with("FWPM_LAYER_INBOUND_TRANSPORT_")
                    && name.ends_with("_DISCARD")),
            "filtro {} en {name}",
            f.filter_id
        );
    }

    // 16 de arranque (`BOOTTIME`), pero no son los 16 de las otras capas: 12 están en ellas y
    // 4 en `ALE_AUTH_RECV_ACCEPT` (fixture README, "Filtros de amwall").
    let boot: Vec<&&Filter> = filters.iter().filter(|f| f.is_boot_time()).collect();
    assert_eq!(boot.len(), 16);
    assert_eq!(others.iter().filter(|f| f.is_boot_time()).count(), 12);
    assert_eq!(
        boot.iter()
            .filter(|f| layer_name(f).starts_with("FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_"))
            .count(),
        4
    );
}

#[test]
fn catch_all_90255_is_a_hard_block() {
    let f = SNAP.filter_by_id(90255).expect("filtro 90255");
    assert_eq!(f.name, "amwall default-catch-all");
    assert_eq!(f.action.action_type, ActionType::Block);
    assert_eq!(f.action.action_type.name(), "FWP_ACTION_BLOCK");
    assert_eq!(
        f.flags.bits,
        filter::PERSISTENT | filter::CLEAR_ACTION_RIGHT
    );
    assert!(f.flags.unknown.is_empty());
    assert_eq!(
        f.flags.describe(&FILTER_FLAGS),
        "PERSISTENT|CLEAR_ACTION_RIGHT"
    );
    assert_eq!(f.effective_weight, 0x8000_0000_0000_0000);
    assert_eq!(f.weight, RequestedWeight::Range(8));
    assert_eq!(f.weight_range(), 8);
    assert_eq!(f.action_strength(), Some(ActionStrength::HardBlock));
    assert_eq!(f.layer_key, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
    assert_eq!(f.sublayer_key, Key::parse(AMWALL_SUBLAYER));
    assert_eq!(SNAP.effective_provider(f), Some(&amwall_provider()));
    assert!(f.conditions.is_empty());
    assert!(f.is_persistent());

    // Uno por capa ALE, todos iguales salvo la capa.
    for (id, layer_key) in [
        (90256, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        (90257, wellknown::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
        (90258, wellknown::FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
    ] {
        let g = SNAP.filter_by_id(id).expect("catch-all");
        assert_eq!(g.name, f.name);
        assert_eq!(g.layer_key, layer_key);
        assert_eq!(g.action_strength(), Some(ActionStrength::HardBlock));
        assert_eq!(g.effective_weight, f.effective_weight);
    }
}

#[test]
fn amwall_sublayer_outweighs_microsoft() {
    let amwall_key = Key::parse(AMWALL_SUBLAYER);
    let amwall = SNAP.sublayer(&amwall_key).expect("subcapa de amwall");
    assert_eq!(amwall.name, "amwall sublayer");
    assert_eq!(amwall.weight, 0xFFFE);
    assert_eq!(amwall.provider_key, Some(amwall_provider()));

    // Las otras 20 son de Microsoft (de fwpmu.h o de un proveedor "Microsoft Corporation"),
    // y ninguna pasa de 0xC000; la más alta, `FWPM_SUBLAYER_RPC_AUDIT`, pesa justo eso.
    let others: Vec<_> = SNAP
        .sublayers()
        .iter()
        .filter(|s| s.key != amwall_key)
        .collect();
    assert_eq!(others.len(), 20);
    for s in &others {
        assert!(s.weight <= 0xC000, "{:?} pesa {:#x}", s.key, s.weight);
    }
    assert_eq!(others.iter().map(|s| s.weight).max(), Some(0xC000));
    let rpc_audit = SNAP
        .sublayer(&Key::Guid(wellknown::FWPM_SUBLAYER_RPC_AUDIT))
        .expect("RPC_AUDIT");
    assert_eq!(rpc_audit.weight, 0xC000);
    let mpssvc = SNAP
        .sublayer(&Key::Guid(wellknown::FWPM_SUBLAYER_MPSSVC_WF))
        .expect("Firewall de Windows");
    assert_eq!(mpssvc.weight, 2);
}

#[test]
fn amwall_provider_has_no_service() {
    let p = SNAP
        .provider(&amwall_provider())
        .expect("proveedor de amwall");
    assert_eq!(p.name, "amwall");
    assert_eq!(p.service_name, None);
    assert!(
        p.description.starts_with("Rust port of simplewall"),
        "{}",
        p.description
    );
    assert_eq!(p.flags.bits, rewall_model::flags::provider::PERSISTENT);
    // Los de Windows sí lo dicen, cuando lo tienen.
    let wf = SNAP
        .provider(&Key::Guid(wellknown::FWPM_PROVIDER_MPSSVC_WF))
        .expect("proveedor del Firewall de Windows");
    assert_eq!(wf.service_name.as_deref(), Some("mpssvc"));
}

#[test]
fn effective_provider_resolves_filters_without_provider_key() {
    // Los que no traen providerKey responden al proveedor de su subcapa.
    let mut without = 0;
    for f in SNAP.filters().iter().filter(|f| f.provider_key.is_none()) {
        without += 1;
        let from_sublayer = SNAP
            .sublayer(&f.sublayer_key)
            .and_then(|s| s.provider_key.as_ref());
        assert_eq!(
            SNAP.effective_provider(f),
            from_sublayer,
            "filtro {}",
            f.filter_id
        );
    }
    // En esta copia no hay ninguno: los 1094 llevan providerKey, también los 472 de amwall
    // (contra lo que decía la especificación; ver fixture README). El caso sin providerKey lo
    // prueban los tests unitarios de rewall-netsh y rewall-model.
    assert_eq!(without, 0);
    let amwall = amwall_provider();
    let amwall_sublayer = Key::parse(AMWALL_SUBLAYER);
    for f in SNAP
        .filters()
        .iter()
        .filter(|f| f.sublayer_key == amwall_sublayer)
    {
        assert_eq!(
            f.provider_key.as_ref(),
            Some(&amwall),
            "filtro {}",
            f.filter_id
        );
    }
}

#[test]
fn there_are_filters_in_discard_layers() {
    let discard: Vec<&Filter> = SNAP
        .filters()
        .iter()
        .filter(|f| layer_name(f).ends_with("_DISCARD"))
        .collect();
    assert!(!discard.is_empty());
    // Entre ellos, los dos "stealth" de amwall, que `show filters` no enseñaba.
    for (id, layer_key, callout) in [
        (
            90328,
            wellknown::FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
            "FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP",
        ),
        (
            90329,
            wellknown::FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD,
            "FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP",
        ),
    ] {
        let f = SNAP.filter_by_id(id).expect("filtro stealth");
        assert!(discard.iter().any(|d| d.filter_id == id));
        assert_eq!(f.name, "amwall stealth-tcp-rst-silent-drop");
        assert_eq!(f.layer_key, layer_key);
        assert!(layer::layer_by_key(layer_key).is_some_and(|l| l.is_discard()));
        assert_eq!(f.action.action_type, ActionType::CalloutTerminating);
        assert_eq!(f.action.callout_key, Some(Key::parse(callout)));
        assert_eq!(f.action_strength(), Some(ActionStrength::Callout));
    }
}

#[test]
fn allow_curl_has_its_nt_path() {
    let curl: Vec<&Filter> = SNAP
        .filters()
        .iter()
        .filter(|f| f.name == "Allow curl.exe")
        .collect();
    // Dos curl.exe (system32 y Git) en las cuatro capas ALE.
    assert_eq!(curl.len(), 8);
    for f in &curl {
        assert_eq!(f.action.action_type, ActionType::Permit);
        assert_eq!(f.weight_range(), 9);
        assert_eq!(f.conditions.len(), 1);
        let c = &f.conditions[0];
        assert_eq!(c.field, wellknown::FWPM_CONDITION_ALE_APP_ID);
        assert_eq!(c.match_type, MatchType::Equal);
        assert!(matches!(c.value, ConditionValue::Blob(_)));
    }
    let path = |id| {
        SNAP.filter_by_id(id).expect("Allow curl.exe").conditions[0]
            .value
            .blob_as_utf16()
            .expect("blob")
    };
    assert_eq!(
        path(90173),
        r"\device\harddiskvolume2\windows\system32\curl.exe"
    );
    assert_eq!(
        path(90197),
        r"\device\harddiskvolume2\program files\git\ucrt64\bin\curl.exe"
    );
    assert_eq!(
        SNAP.filter_by_id(90173).map(|f| &f.layer_key),
        Some(&Key::Guid(wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4))
    );
    // Ningún "Allow java.exe": por eso java se quedaba sin red.
    assert!(SNAP.filters().iter().all(|f| f.name != "Allow java.exe"));
}

#[test]
fn every_condition_value_is_understood() {
    let mut types: HashMap<&'static str, usize> = HashMap::new();
    let mut total = 0;
    for f in SNAP.filters() {
        for c in &f.conditions {
            total += 1;
            assert!(
                !matches!(c.value, ConditionValue::Unknown { .. }),
                "filtro {}: {:?}",
                f.filter_id,
                c.value
            );
            *types.entry(kind(&c.value)).or_default() += 1;
        }
    }
    assert_eq!(total, 2852);
    // Los once tipos que hay en el fixture, con sus recuentos.
    let expected = [
        ("U32", 866),
        ("Blob", 536),
        ("U8", 461),
        ("U16", 352),
        ("SecurityDescriptor", 336),
        ("Range", 208),
        ("V4AddrMask", 33),
        ("V6AddrMask", 26),
        ("U64", 16),
        ("Sid", 16),
        ("ByteArray16", 2),
    ];
    assert_eq!(types.len(), expected.len(), "{types:?}");
    for (kind, count) in expected {
        assert_eq!(types.get(kind), Some(&count), "{kind}");
    }
}

fn kind(value: &ConditionValue) -> &'static str {
    match value {
        ConditionValue::U8(_) => "U8",
        ConditionValue::U16(_) => "U16",
        ConditionValue::U32(_) => "U32",
        ConditionValue::U64(_) => "U64",
        ConditionValue::Blob(_) => "Blob",
        ConditionValue::Sid(_) => "Sid",
        ConditionValue::SecurityDescriptor(_) => "SecurityDescriptor",
        ConditionValue::V4AddrMask { .. } => "V4AddrMask",
        ConditionValue::V6AddrMask { .. } => "V6AddrMask",
        ConditionValue::Range { .. } => "Range",
        ConditionValue::ByteArray16(_) => "ByteArray16",
        _ => "otro",
    }
}

#[test]
fn has_filter_origin_de_windows_11_se_lee_como_el_bit_0x1000() {
    // netsh de Windows 11 escribe `FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN`, que el SDK 26100 llama
    // `RESERVED0` (0x1000): comprobado con la API en el test de administrador
    // `snapshot_coincide_con_netsh_wfp_show_state` (prompt 11).
    let with_origin = SNAP
        .filters()
        .iter()
        .filter(|f| f.flags.contains(filter::HAS_FILTER_ORIGIN))
        .count();
    assert_eq!(with_origin, 186);
    // Y no queda ninguna flag de filtro sin traducir a su bit.
    let unknown: Vec<_> = SNAP
        .filters()
        .iter()
        .flat_map(|f| &f.flags.unknown)
        .collect();
    assert!(unknown.is_empty(), "{unknown:?}");
}
