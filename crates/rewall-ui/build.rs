//! Cómo se enlaza `rewall-ui.exe`:
//!
//! - `/DEPENDENTLOADFLAG:0x800`: las DLL que importa salen solo de System32, también si se lanza a través
//!   de un enlace cuya carpeta controla otro (D26).
//! - El manifiesto, dentro: con él, Windows no mira uno ni una carpeta `.local` al lado del programa.
//! - El icono de `assets/logo/`, como recurso. El `.res` se escribe aquí: es un formato sencillo y así no
//!   hace falta ninguna dependencia ni `rc.exe`.

use std::path::{Path, PathBuf};
use std::{env, fs};

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;

/// Un recurso de un `.res`: su cabecera y sus datos, alineados a 4.
fn resource(res: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    res.extend((data.len() as u32).to_le_bytes());
    res.extend(32u32.to_le_bytes());
    for number in [0xFFFF, kind, 0xFFFF, id] {
        res.extend(number.to_le_bytes());
    }
    res.extend(0u32.to_le_bytes());
    // Movible y puro, sin idioma.
    res.extend(0x1030u16.to_le_bytes());
    res.extend(0u16.to_le_bytes());
    res.extend([0; 8]);
    res.extend(data);
    res.resize(res.len().next_multiple_of(4), 0);
}

fn icon_resources(ico: &[u8]) -> Vec<u8> {
    let count = u16::from_le_bytes([ico[4], ico[5]]);
    // La cabecera vacía con la que empieza todo `.res`.
    let mut res = vec![0, 0, 0, 0, 32, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0];
    res.resize(32, 0);
    let mut group = ico[..6].to_vec();
    for index in 0..count {
        let at = 6 + usize::from(index) * 16;
        let entry = &ico[at..at + 16];
        let number = |from: usize| {
            u32::from_le_bytes([
                entry[from],
                entry[from + 1],
                entry[from + 2],
                entry[from + 3],
            ])
        };
        let (length, start) = (number(8) as usize, number(12) as usize);
        let id = index + 1;
        resource(&mut res, RT_ICON, id, &ico[start..start + length]);
        // Como en el `.ico`, con el número del recurso en lugar de la posición.
        group.extend(&entry[..12]);
        group.extend(id.to_le_bytes());
    }
    resource(&mut res, RT_GROUP_ICON, 1, &group);
    res
}

fn main() {
    let Ok(root) = env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let Ok(out) = env::var("OUT_DIR") else {
        return;
    };
    let config = slint_build::CompilerConfiguration::new().with_style("fluent".into());
    if let Err(error) = slint_build::compile_with_config("ui/window.slint", config) {
        println!("cargo:warning={error}");
        std::process::exit(1);
    }
    let root = PathBuf::from(root);
    let ico = root.join("../../assets/logo/rewall.ico");
    let manifest = root.join("rewall-ui.manifest");
    for path in [&ico, &manifest, &root.join("build.rs")] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    let res = Path::new(&out).join("rewall-ui.res");
    let written = fs::read(&ico).and_then(|ico| fs::write(&res, icon_resources(&ico)));
    if let Err(error) = written {
        println!("cargo:warning=sin el icono del programa: {error}");
    } else {
        println!("cargo:rustc-link-arg-bins={}", res.display());
    }
    println!("cargo:rustc-link-arg-bins=/DEPENDENTLOADFLAG:0x800");
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!(
        "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
        manifest.display()
    );
    // El nivel de permisos ya lo dice el manifiesto.
    println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
}
