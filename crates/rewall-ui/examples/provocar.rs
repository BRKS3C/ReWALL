//! Para probar la bandeja a mano: provoca un bloqueo que ReWALL ve y del que avisa. **Necesita
//! administrador.** El filtro es de una sesión WFP dinámica con el proveedor y la subcapa de los tests, solo
//! bloquea a este programa hacia `192.0.2.1:9` y desaparece al salir.
//!
//! `cargo run -p rewall-ui --example provocar`, o `-- 90` para que reintente cada segundo durante 90 s, como
//! un programa sin red que no se rinde.

use std::net::{SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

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
    let seconds = std::env::args().nth(1).and_then(|text| text.parse().ok());
    let end = Instant::now() + Duration::from_secs(seconds.unwrap_or(0));
    let mut tries = 0u32;
    while tries < 3 || Instant::now() < end {
        let result = TcpStream::connect_timeout(&to, Duration::from_secs(1));
        println!("{to}: {:?}", result.map(|_| ()));
        tries += 1;
        if Instant::now() < end {
            thread::sleep(Duration::from_secs(1));
        }
    }
    // Los descartes llegan por lotes y el aviso espera a juntarse con los siguientes.
    thread::sleep(Duration::from_secs(8));
    drop(block);
}
