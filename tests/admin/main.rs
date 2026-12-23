//! Tests de administrador de ReWALL: leen la WFP real y sus eventos de red, provocan un
//! descarte, crean enlaces simbólicos, confían por un momento en certificados de prueba e instalan un
//! servicio de prueba (ver `tests/README.md`, "Tests que necesitan administrador"). Solo se compilan
//! con la feature `admin-tests` y se ejecutan elevados, uno detrás de otro:
//!
//! ```powershell
//! cargo test -p rewall-tests --features admin-tests -- --test-threads=1
//! ```
//!
//! Claude los lanza con `tests/admin/run-admin-tests.ps1` y la tarea `\Claude\AdminRunner`.
//! Solo `eventos_de_red`, `cli`, `servicio`, `servicio_descartes`, `servicio_pipe`, `avisos` e `historial` crean
//! objetos en WFP, y siempre en una sesión
//! dinámica con el proveedor y la subcapa de los tests (`rewall_sys::wfp::test_support`): Windows los borra al
//! cerrar la sesión o si el proceso muere. `servicio_descartes` apaga además la recogida de eventos, y la deja
//! como estaba.

mod avisos;
mod cli;
#[path = "../integration/cli_json.rs"]
mod cli_json;
mod enlace_a_la_red;
mod eventos_de_red;
mod firma;
mod historial;
mod named_pipe;
mod servicio;
mod servicio_descartes;
mod servicio_pipe;
mod wfp_en_vivo;

use std::path::{Path, PathBuf};

/// Lo primero de cada test: si el proceso no está elevado, el test **falla** (nunca se salta).
fn require_admin() {
    assert!(
        rewall_sys::wfp::is_elevated(),
        "ejecuta los tests de administrador desde una consola elevada o con la tarea \
         \\Claude\\AdminRunner (tests/README.md, «Tests que necesitan administrador»)"
    );
}

/// Una carpeta nueva en `%TEMP%` (fuera del repositorio), que se borra al soltarla.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("ReWALL-admin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("se crea la carpeta temporal");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
