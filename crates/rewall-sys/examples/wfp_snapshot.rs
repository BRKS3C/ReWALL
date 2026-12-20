//! Mide `rewall_sys::wfp::snapshot()`: cuántos objetos lee y cuánto tarda. Solo lee (no cambia
//! nada en WFP) y exige administrador: Claude lo lanza con la tarea `\Claude\AdminRunner`
//! (`SKILLS.md`, "Leer WFP en vivo"). No escribe nombres ni rutas, solo cuentas y tiempos.
//!
//! ```powershell
//! cargo build --release -p rewall-sys --example wfp_snapshot
//! target\release\examples\wfp_snapshot.exe 30     # vueltas (de 1 a 1000; 20 si no se dice)
//! ```

use std::process::ExitCode;
use std::time::{Duration, Instant};

use rewall_sys::wfp;

fn main() -> ExitCode {
    if !wfp::is_elevated() {
        eprintln!("leer WFP exige administrador: ejecútalo elevado o con \\Claude\\AdminRunner");
        return ExitCode::FAILURE;
    }
    let rounds: usize = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(20)
        .clamp(1, 1000);

    let mut times: Vec<Duration> = Vec::with_capacity(rounds);
    let mut counts = String::new();
    for _ in 0..rounds {
        let start = Instant::now();
        match wfp::snapshot() {
            Ok(snapshot) => {
                times.push(start.elapsed());
                counts = format!(
                    "{} proveedores, {} subcapas, {} capas y {} filtros",
                    snapshot.providers().len(),
                    snapshot.sublayers().len(),
                    snapshot.layers().len(),
                    snapshot.filters().len()
                );
            }
            Err(error) => {
                eprintln!("no se pudo leer WFP: {error}");
                return ExitCode::FAILURE;
            }
        }
    }
    let first = times[0];
    times.sort();
    println!("{counts}");
    println!(
        "snapshot() en {rounds} vueltas: la primera {first:.1?}; mínimo {:.1?}, mediana {:.1?} y \
         máximo {:.1?}",
        times[0],
        times[times.len() / 2],
        times[times.len() - 1]
    );
    ExitCode::SUCCESS
}
