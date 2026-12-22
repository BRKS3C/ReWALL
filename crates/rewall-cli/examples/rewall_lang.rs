//! `rewall` en el idioma que se diga, sin cambiar el de Windows, para leer sus textos a mano:
//!
//! ```powershell
//! cargo run -q -p rewall-cli --example rewall_lang -- en why --last
//! ```

use std::process::ExitCode;

use rewall_model::Lang;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let lang = match args.next().as_deref().and_then(|a| a.to_str()) {
        Some("es") => Lang::Es,
        Some("en") => Lang::En,
        _ => {
            eprintln!("uso: rewall_lang <es|en> <argumentos de rewall>");
            return ExitCode::from(rewall_cli::exit::USAGE);
        }
    };
    let code = rewall_cli::run(
        args,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
        &rewall_cli::LiveSystem::with_lang(lang),
    );
    ExitCode::from(code)
}
