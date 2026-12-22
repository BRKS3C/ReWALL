//! `rewall-service`: el servicio de Windows de ReWALL. Toda la lógica está en la biblioteca.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    rewall_service::main()
}
