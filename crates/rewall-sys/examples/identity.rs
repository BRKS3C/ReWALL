//! Muestra lo que `LiveProbe` sabe de unos ejecutables: su ruta NT (ida y vuelta), su versión y
//! su firma. Sin administrador y sin tocar la red.
//!
//! ```powershell
//! cargo run -p rewall-sys --example identity -- C:\Windows\System32\cmd.exe
//! ```

use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

use rewall_model::SystemProbe;
use rewall_sys::LiveProbe;

fn main() -> ExitCode {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("uso: identity <ruta>…");
        return ExitCode::from(2);
    }
    for path in &paths {
        let path = Path::new(path);
        println!("{}", path.display());
        let start = Instant::now();
        match LiveProbe.dos_to_nt_path(path) {
            Ok(nt) => {
                println!("  NT:        {nt}");
                match LiveProbe.nt_to_dos_path(&nt) {
                    Ok(Some(back)) => println!("  de vuelta: {}", back.display()),
                    Ok(None) => println!("  de vuelta: (sin letra de unidad)"),
                    Err(e) => println!("  de vuelta: {e}"),
                }
            }
            Err(e) => println!("  NT:        {e}"),
        }
        match LiveProbe.program_identity(path) {
            Ok(Some(identity)) => println!("  identidad: {identity:#?}"),
            Ok(None) => println!("  identidad: el archivo no existe"),
            Err(e) => println!("  identidad: {e}"),
        }
        println!("  ({:?})", start.elapsed());
    }
    ExitCode::SUCCESS
}
