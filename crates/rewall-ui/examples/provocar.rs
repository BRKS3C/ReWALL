//! Para probar la bandeja a mano: provoca un bloqueo que ReWALL ve y del que avisa. **Necesita
//! administrador.** El filtro es de una sesión WFP dinámica con el proveedor y la subcapa de los tests, solo
//! bloquea a este programa hacia `192.0.2.1:9` y desaparece al salir.
//!
//! `cargo run -p rewall-ui --example provocar`

use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::Duration;

use rewall_sys::wfp::test_support::{TEST_BLOCK_ADDR, TEST_BLOCK_PORT, TestBlockSession};

fn main() {
    let block = match TestBlockSession::open() {
        Ok(block) => block,
        Err(error) => {
            eprintln!("no se puede crear el bloqueo de prueba: {error}");
            std::process::exit(1);
        }
    };
    let to = SocketAddr::from((TEST_BLOCK_ADDR, TEST_BLOCK_PORT));
    for _ in 0..3 {
        let result = TcpStream::connect_timeout(&to, Duration::from_secs(1));
        println!("{to}: {:?}", result.map(|_| ()));
    }
    // Los descartes llegan por lotes y el aviso espera a juntarse con los siguientes.
    thread::sleep(Duration::from_secs(8));
    drop(block);
}
