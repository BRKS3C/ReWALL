//! `rewall`: la línea de órdenes de ReWALL. Por ahora solo imprime la versión; `why` y
//! `status` llegan en el prompt 13.

#![forbid(unsafe_code)]

fn main() {
    println!("rewall {}", env!("CARGO_PKG_VERSION"));
}
