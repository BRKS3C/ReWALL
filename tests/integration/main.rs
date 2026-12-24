//! Tests de integración de ReWALL: combinan varios módulos sin tocar la WFP real (ver
//! `tests/README.md`). Los prompts siguientes añaden aquí sus módulos.

mod cli;
mod cli_idiomas;
mod cli_json;
mod cli_servicio;
mod diag_amwall;
mod golden;
mod ipc_amwall;
mod live_probe;
mod logo;
mod netsh_amwall;
mod scripts_admin;
mod textos;

use rewall_model::{Guid, Key, layer, wellknown};

/// GUID del proveedor de ReWALL (`CLAUDE.md`, "Seguridad"). No cambia nunca.
const REWALL_PROVIDER: &str = "{f8e9033f-19be-4a90-8429-34183a59d599}";

#[test]
fn model_guid_and_layer_table() {
    let guid: Guid = REWALL_PROVIDER.parse().expect("GUID válido");
    assert_eq!(guid.to_string(), REWALL_PROVIDER);

    let connect = Key::parse("FWPM_LAYER_ALE_AUTH_CONNECT_V4");
    assert_eq!(connect, wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4);
    assert_eq!(
        layer::layer_name(&connect),
        Some("FWPM_LAYER_ALE_AUTH_CONNECT_V4")
    );
}
