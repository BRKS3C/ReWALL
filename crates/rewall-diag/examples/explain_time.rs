//! Mide cuánto tarda `explain_program` sobre una copia de `netsh wfp show state` (CA6).
//!
//! ```text
//! cargo run -p rewall-diag --release --example explain_time -- <state.xml> [veces] [ruta NT…]
//! ```
//!
//! Sin rutas NT, usa las de `java.exe` y `curl.exe` del fixture del caso amwall. Solo escribe
//! tiempos y veredictos, nunca nombres de filtros ni rutas del archivo: se puede usar con una
//! copia sin anonimizar. La sonda del sistema es falsa (todo "no existe"): mide el motor, no
//! las consultas a Windows.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use rewall_diag::{Query, explain_program};
use rewall_model::{
    KnownFolder, ProbeError, ProgramIdentity, ServiceState, SystemProbe, UninstallEntry,
};

const DEFAULT_APPS: &[&str] = &[
    r"\device\harddiskvolume2\program files\java\jdk-21\bin\java.exe",
    r"\device\harddiskvolume2\windows\system32\curl.exe",
];

/// Un sistema en el que no existe nada.
struct Nothing;

impl SystemProbe for Nothing {
    fn file_stamp(
        &self,
        _: &std::path::Path,
    ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
        Ok(None)
    }
    fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
        Ok(false)
    }
    fn nt_to_dos_path(&self, _: &str) -> Result<Option<PathBuf>, ProbeError> {
        Ok(None)
    }
    fn service_state(&self, _: &str) -> Result<ServiceState, ProbeError> {
        Ok(ServiceState::Missing)
    }
    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        Ok(Vec::new())
    }
    fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        Ok(None)
    }
    fn program_identity(&self, _: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        Ok(None)
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("uso: explain_time <state.xml> [veces] [ruta NT…]");
        return ExitCode::from(2);
    };
    let runs: usize = args
        .next()
        .and_then(|n| n.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(20);
    let apps: Vec<String> = args.collect();
    let apps: Vec<String> = if apps.is_empty() {
        DEFAULT_APPS.iter().map(|a| (*a).to_owned()).collect()
    } else {
        apps
    };

    let start = Instant::now();
    let snap = match rewall_netsh::read_state_file(&path) {
        Ok(snap) => snap,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let read = start.elapsed();

    println!(
        "perfil: {}",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    println!(
        "lectura del XML (una vez): {:.1} ms, {} filtros",
        ms(read),
        snap.filters().len()
    );
    for (i, app) in apps.iter().enumerate() {
        let query = Query::outbound_tcp(app.as_str());
        let mut times = Vec::with_capacity(runs);
        let mut verdict = None;
        for _ in 0..runs {
            let start = Instant::now();
            let d = explain_program(&snap, &query, &Nothing);
            times.push(start.elapsed());
            verdict = Some(d.verdict);
        }
        println!(
            "programa {} ({runs} veces, {:?}): {}",
            i + 1,
            verdict,
            summary(&mut times)
        );
    }
    ExitCode::SUCCESS
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

/// Mínimo, mediana y máximo, en milisegundos.
fn summary(times: &mut [Duration]) -> String {
    times.sort();
    let (Some(&min), Some(&max)) = (times.first(), times.last()) else {
        return String::from("sin medidas");
    };
    let median = times[times.len() / 2];
    format!(
        "mín {:.2} ms, mediana {:.2} ms, máx {:.2} ms",
        ms(min),
        ms(median),
        ms(max)
    )
}
