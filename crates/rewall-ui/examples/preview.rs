//! Guarda el menú de cada estado, en claro y oscuro y a 100, 150 y 200 %, como BMP en una carpeta: para
//! mirar el aspecto sin tener que poner el PC en cada situación.
//!
//! `cargo run -p rewall-ui --example preview -- <carpeta> [es|en]`

use std::path::PathBuf;

use rewall_model::Lang;
use rewall_sys::ui::{Picture, picture};
use rewall_ui::state::{Down, Status};
use rewall_ui::view::view;

fn bmp(picture: &Picture) -> Vec<u8> {
    let data = picture.pixels.len() * 4;
    let mut file = b"BM".to_vec();
    let word = |file: &mut Vec<u8>, value: u32| file.extend(value.to_le_bytes());
    word(&mut file, (54 + data) as u32);
    word(&mut file, 0);
    word(&mut file, 54);
    word(&mut file, 40);
    word(&mut file, picture.width as u32);
    // Negativo: de arriba abajo.
    word(&mut file, (-picture.height) as u32);
    file.extend(1u16.to_le_bytes());
    file.extend(32u16.to_le_bytes());
    for _ in 0..6 {
        word(&mut file, 0);
    }
    for pixel in &picture.pixels {
        word(&mut file, *pixel);
    }
    file
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let folder = PathBuf::from(args.next().unwrap_or_else(|| "preview".to_owned()));
    let lang = match args.next().as_deref() {
        Some("en") => Lang::En,
        _ => Lang::Es,
    };
    std::fs::create_dir_all(&folder)?;
    let states = [
        ("funcionando", Status::Working { new_blocks: 0 }),
        ("bloqueos", Status::Working { new_blocks: 3 }),
        ("parado", Status::Down(Down::Stopped)),
    ];
    for (name, status) in states {
        for (theme, dark) in [("oscuro", true), ("claro", false)] {
            for percent in [100u16, 150, 200] {
                let scale = f32::from(percent) / 100.0;
                // Con "Salir" señalado, que es como se ve al recorrerlo con el teclado.
                if let Some(image) = picture(&view(status, lang), scale, dark, Some(2)) {
                    let file = folder.join(format!("menu-{name}-{theme}-{percent}.bmp"));
                    std::fs::write(file, bmp(&image))?;
                }
            }
        }
    }
    Ok(())
}
