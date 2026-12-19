//! Lee una copia de `netsh wfp show state`, dice qué contiene y cuánto se tarda en leerla.
//!
//! ```text
//! cargo run -p rewall-netsh --example read_state -- <state.xml> [veces]
//! cargo run -p rewall-netsh --release --example read_state -- <state.xml> [veces]
//! ```
//!
//! Si la lectura va bien, solo escribe recuentos y tiempos, nunca nombres ni rutas del archivo:
//! se puede usar con una copia sin anonimizar. Un error sí puede citar la ruta pasada o una
//! clave del XML: no copiarlo a un informe sin mirarlo.

use std::process::ExitCode;
use std::time::{Duration, Instant};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("uso: read_state <state.xml> [veces]");
        return ExitCode::from(2);
    };
    let runs: usize = args
        .next()
        .and_then(|n| n.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(20);

    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("no se pudo leer el archivo: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Solo el árbol de roxmltree, para saber cuánto es del lector y cuánto del XML.
    let xml = match rewall_netsh::trim_document(&bytes).map(std::str::from_utf8) {
        Ok(Ok(xml)) => xml,
        _ => {
            eprintln!("no es un XML de netsh en UTF-8");
            return ExitCode::FAILURE;
        }
    };

    // Archivo entero (abrir, leer y convertir) y solo la conversión, desde memoria.
    let mut whole = Vec::with_capacity(runs);
    let mut parse_only = Vec::with_capacity(runs);
    let mut tree_only = Vec::with_capacity(runs);
    let mut last = None;
    for _ in 0..runs {
        let start = Instant::now();
        let tree = roxmltree::Document::parse(xml).map(|doc| doc.descendants().count());
        tree_only.push(start.elapsed());
        if let Err(e) = tree {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }

        let start = Instant::now();
        let snap = match rewall_netsh::read_state_file(&path) {
            Ok(snap) => snap,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        whole.push(start.elapsed());
        drop(snap);

        let start = Instant::now();
        let snap = match rewall_netsh::parse_state(&bytes) {
            Ok(snap) => snap,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        };
        parse_only.push(start.elapsed());
        last = Some(snap);
    }

    if let Some(snap) = last {
        let conditions: usize = snap.filters().iter().map(|f| f.conditions.len()).sum();
        println!(
            "{} bytes: {} proveedores, {} subcapas, {} capas, {} filtros, {} condiciones",
            bytes.len(),
            snap.providers().len(),
            snap.sublayers().len(),
            snap.layers().len(),
            snap.filters().len(),
            conditions
        );
    }
    println!(
        "perfil: {}",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    println!("read_state_file ({runs} veces): {}", summary(&mut whole));
    println!(
        "parse_state     ({runs} veces): {}",
        summary(&mut parse_only)
    );
    println!(
        "solo roxmltree  ({runs} veces): {}",
        summary(&mut tree_only)
    );
    ExitCode::SUCCESS
}

/// Mínimo, mediana y máximo, en milisegundos.
fn summary(times: &mut [Duration]) -> String {
    times.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1000.0;
    let (Some(&min), Some(&max)) = (times.first(), times.last()) else {
        return String::from("sin medidas");
    };
    let median = times[times.len() / 2];
    format!(
        "mín {:.1} ms, mediana {:.1} ms, máx {:.1} ms",
        ms(min),
        ms(median),
        ms(max)
    )
}
