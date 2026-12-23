//! Genera los iconos de `assets/logo/` a partir de sus SVG, para no retocar nunca un `.ico` a
//! mano (y el PNG del logo que Windows enseña en los avisos). Uso, desde cualquier carpeta del repositorio:
//!
//! ```text
//! cargo run --release --manifest-path scripts/logo/Cargo.toml              # genera los .ico
//! cargo run --release --manifest-path scripts/logo/Cargo.toml -- --check   # solo comprueba
//! cargo run --release --manifest-path scripts/logo/Cargo.toml -- <svg> <lado> <png>
//! ```
//!
//! Los tamaños pequeños salen de su propio SVG: el grande no se lee ahí. Hasta 24 px en general; en el
//! icono de servicio parado, hasta 20, porque su «×», dibujada píxel a píxel, se ve a cuadros a partir de 24.

use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg::Tree;
use std::error::Error;
use std::path::Path;

type Resultado<T> = Result<T, Box<dyn Error>>;

/// Los que usa Windows entre el 100 % y el 300 % de escala, y 256 para el Explorador.
const LADOS: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 256];

/// El logo de los avisos de Windows: la ruta de su registro pide una imagen, no un `.ico`.
const AVISO: (&str, &str, u32) = ("rewall-aviso.png", "rewall.svg", 256);

/// Icono, SVG pequeño, SVG grande y el último tamaño que sale del pequeño. Los de la bandeja parten del logo
/// pequeño en todos.
const ICONOS: [(&str, &str, &str, u32); 4] = [
    ("rewall.ico", "rewall-pequeno.svg", "rewall.svg", 24),
    (
        "bandeja-activo.ico",
        "rewall-pequeno.svg",
        "rewall-pequeno.svg",
        24,
    ),
    (
        "bandeja-bloqueos.ico",
        "bandeja-bloqueos.svg",
        "bandeja-bloqueos.svg",
        24,
    ),
    (
        "bandeja-parado.ico",
        "bandeja-parado.svg",
        "bandeja-parado-grande.svg",
        20,
    ),
];

fn main() -> Resultado<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => generar(false),
        ["--check"] => generar(true),
        [svg, lado, png] => {
            dibujar(Path::new(svg), lado.parse()?)?.save_png(png)?;
            Ok(())
        }
        _ => Err("uso: rewall-logo [--check | <svg> <lado> <png>]".into()),
    }
}

fn generar(solo_comprobar: bool) -> Resultado<()> {
    let logo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/logo");
    let mut viejos = Vec::new();
    for (nombre, pequeno, grande, hasta) in ICONOS {
        let mut imagenes = Vec::new();
        for lado in LADOS {
            let svg = if lado <= hasta { pequeno } else { grande };
            imagenes.push(dibujar(&logo.join(svg), lado)?);
        }
        let nuevo = ico(&imagenes)?;
        let destino = logo.join(nombre);
        if !solo_comprobar {
            std::fs::write(&destino, &nuevo)?;
            println!("{nombre}: {} bytes", nuevo.len());
        } else if std::fs::read(&destino).ok().as_ref() != Some(&nuevo) {
            viejos.push(nombre);
        }
    }
    let (nombre, svg, lado) = AVISO;
    let nuevo = dibujar(&logo.join(svg), lado)?.encode_png()?;
    let destino = logo.join(nombre);
    if !solo_comprobar {
        std::fs::write(&destino, &nuevo)?;
        println!("{nombre}: {} bytes", nuevo.len());
    } else if std::fs::read(&destino).ok().as_ref() != Some(&nuevo) {
        viejos.push(nombre);
    }
    if viejos.is_empty() {
        return Ok(());
    }
    Err(format!(
        "no coinciden con sus SVG: {}. Se rehacen con este programa, sin --check",
        viejos.join(", ")
    )
    .into())
}

fn dibujar(svg: &Path, lado: u32) -> Resultado<Pixmap> {
    let datos = std::fs::read(svg).map_err(|e| format!("{}: {e}", svg.display()))?;
    let arbol = Tree::from_data(&datos, &Default::default(), &Default::default())?;
    let mut imagen = Pixmap::new(lado, lado).ok_or("el lado no puede ser 0")?;
    let (ancho, alto) = (arbol.size().width(), arbol.size().height());
    let escala = Transform::from_scale(lado as f32 / ancho, lado as f32 / alto);
    resvg::render(&arbol, escala, &mut imagen.as_mut());
    Ok(imagen)
}

/// Un `.ico` de 32 bits: PNG para 256 px y mapa de bits para el resto, que es lo que entienden
/// todas las API de iconos de Windows.
fn ico(imagenes: &[Pixmap]) -> Resultado<Vec<u8>> {
    let mut cabecera = Vec::new();
    let mut cuerpo = Vec::new();
    for v in [0, 1, u16::try_from(imagenes.len())?] {
        cabecera.extend(v.to_le_bytes());
    }
    let inicio = 6 + 16 * imagenes.len();
    for i in imagenes {
        let datos = if i.width() == 256 {
            i.encode_png()?
        } else {
            mapa_de_bits(i)
        };
        // 256 no cabe en un byte: se escribe 0.
        let lado = u8::try_from(i.width()).unwrap_or(0);
        cabecera.extend([lado, lado, 0, 0]);
        cabecera.extend(1u16.to_le_bytes());
        cabecera.extend(32u16.to_le_bytes());
        cabecera.extend(u32::try_from(datos.len())?.to_le_bytes());
        cabecera.extend(u32::try_from(inicio + cuerpo.len())?.to_le_bytes());
        cuerpo.extend(datos);
    }
    cabecera.extend(cuerpo);
    Ok(cabecera)
}

/// `BITMAPINFOHEADER`, los píxeles BGRA de abajo arriba y la máscara de 1 bit.
fn mapa_de_bits(i: &Pixmap) -> Vec<u8> {
    let lado = i.width();
    let fila_mascara = lado.div_ceil(32) * 4;
    let mut b = Vec::new();
    b.extend(40u32.to_le_bytes());
    b.extend(lado.to_le_bytes());
    b.extend((lado * 2).to_le_bytes()); // la imagen y su máscara
    b.extend(1u16.to_le_bytes());
    b.extend(32u16.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b.extend((lado * lado * 4 + fila_mascara * lado).to_le_bytes());
    b.extend([0; 16]);
    let filas = i.pixels().chunks(lado as usize);
    for fila in filas.clone().rev() {
        for p in fila {
            let p = p.demultiply();
            b.extend([p.blue(), p.green(), p.red(), p.alpha()]);
        }
    }
    for fila in filas.rev() {
        let mut bits = vec![0u8; fila_mascara as usize];
        for (x, p) in fila.iter().enumerate() {
            if p.alpha() == 0 {
                bits[x / 8] |= 0x80 >> (x % 8);
            }
        }
        b.extend(bits);
    }
    b
}
