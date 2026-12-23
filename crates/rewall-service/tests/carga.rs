//! El programa del servicio, como se publica.

#![allow(clippy::unwrap_used)]

use std::path::Path;

#[path = "../../../tests/support/pe.rs"]
mod pe;

/// R41: el `.exe` publicado arranca en cualquier Windows 10 22H2 u 11, también recién instalado.
#[test]
fn arranca_en_un_windows_limpio() {
    let program = Path::new(env!("CARGO_BIN_EXE_rewall-service"));
    assert_eq!(pe::Pe::read(program).redistributables(), [""; 0]);
}
