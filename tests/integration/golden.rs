//! Comparación con salidas esperadas (*golden*) de `tests/golden/`.
//!
//! Para regenerarlas a propósito, después de un cambio de la salida que se ha revisado a mano:
//!
//! ```powershell
//! $env:REWALL_UPDATE_GOLDEN = '1'; cargo test -p rewall-tests; Remove-Item Env:REWALL_UPDATE_GOLDEN
//! ```
//!
//! Con la variable, cada test escribe su golden en vez de compararlo. Después hay que revisar
//! el diff (`git diff tests/golden`) y anotar el motivo en el informe de `tests/reports/`
//! (`tests/README.md`, "Convenciones").

use std::fs;
use std::path::PathBuf;

/// Variable de entorno que regenera los golden.
pub const UPDATE_VAR: &str = "REWALL_UPDATE_GOLDEN";

/// Ruta de un golden, relativa a `tests/golden/`.
pub fn path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("golden")
        .join(relative)
}

/// Compara `actual` con el golden `relative` o, con `REWALL_UPDATE_GOLDEN=1`, lo escribe.
pub fn assert_golden(relative: &str, actual: &str) {
    let path = path(relative);
    if std::env::var(UPDATE_VAR).as_deref() == Ok("1") {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).expect("se crea la carpeta del golden");
        }
        fs::write(&path, actual).expect("se escribe el golden");
        eprintln!("golden regenerado: {}", path.display());
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "no se pudo leer el golden {} ({e}). Si es nuevo, genéralo con {UPDATE_VAR}=1 y \
             revísalo a mano.",
            path.display()
        )
    });
    assert!(
        expected == actual,
        "la salida no coincide con el golden {}.\n--- esperado ---\n{expected}\n--- obtenido \
         ---\n{actual}\nSi el cambio es correcto y se ha revisado, regenera con {UPDATE_VAR}=1.",
        path.display()
    );
}
