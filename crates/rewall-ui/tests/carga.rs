//! De dónde carga sus DLL `rewall-ui.exe` (D26): solo de System32. Lanzada a través de un enlace, Windows
//! las buscaría en la carpeta del enlace, que otro puede cambiar, y el servicio la acepta como la interfaz.

// Un test: si algo no es lo que se espera, que falle.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const PROGRAM: &str = env!("CARGO_BIN_EXE_rewall-ui");

fn u16_at(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize
}

/// Lo justo de un PE de 64 bits: dónde está cada directorio de datos en el archivo.
struct Pe {
    bytes: Vec<u8>,
    optional: usize,
    sections: Vec<(usize, usize, usize)>,
}

impl Pe {
    fn read(path: &Path) -> Self {
        let bytes = std::fs::read(path).unwrap();
        let header = u32_at(&bytes, 0x3C);
        assert_eq!(&bytes[header..header + 4], b"PE\0\0");
        let count = u16_at(&bytes, header + 6);
        let optional = header + 24;
        assert_eq!(u16_at(&bytes, optional), 0x20B, "de 64 bits");
        let table = optional + u16_at(&bytes, header + 20);
        let sections = (0..count)
            .map(|index| {
                let at = table + index * 40;
                (
                    u32_at(&bytes, at + 12),
                    u32_at(&bytes, at + 8).max(u32_at(&bytes, at + 16)),
                    u32_at(&bytes, at + 20),
                )
            })
            .collect();
        Self {
            bytes,
            optional,
            sections,
        }
    }

    fn offset(&self, address: usize) -> usize {
        let (start, _, file) = self
            .sections
            .iter()
            .find(|(start, size, _)| address >= *start && address < start + size)
            .unwrap();
        file + address - start
    }

    /// Dónde empieza el directorio `index` y lo que mide.
    fn directory(&self, index: usize) -> Option<(usize, usize)> {
        let at = self.optional + 112 + index * 8;
        let address = u32_at(&self.bytes, at);
        (address != 0).then(|| (self.offset(address), u32_at(&self.bytes, at + 4)))
    }

    /// Los nombres de las DLL que importa al arrancar.
    fn imports(&self) -> Vec<String> {
        let (mut at, _) = self.directory(1).unwrap();
        let mut names = Vec::new();
        while u32_at(&self.bytes, at + 12) != 0 {
            let start = self.offset(u32_at(&self.bytes, at + 12));
            let length = self.bytes[start..].iter().position(|&b| b == 0).unwrap();
            let name = String::from_utf8(self.bytes[start..start + length].to_vec()).unwrap();
            names.push(name);
            at += 20;
        }
        names
    }
}

#[test]
fn las_dll_que_importa_solo_salen_de_system32() {
    let pe = Pe::read(Path::new(PROGRAM));
    let (config, _) = pe.directory(10).expect("configuración de carga");
    // `DependentLoadFlags` de `IMAGE_LOAD_CONFIG_DIRECTORY64`: `LOAD_LIBRARY_SEARCH_SYSTEM32`.
    assert_eq!(u16_at(&pe.bytes, config + 0x4E), 0x800);
}

#[test]
fn lleva_dentro_su_manifiesto_y_su_icono() {
    let pe = Pe::read(Path::new(PROGRAM));
    let (start, length) = pe.directory(2).expect("recursos");
    let resources = &pe.bytes[start..start + length];
    let text = String::from_utf8_lossy(resources);
    assert!(text.contains("ReWALL.UI"), "sin manifiesto");
    // En el directorio de recursos: 3 es un icono, 14 un grupo de iconos y 24 un manifiesto.
    let count = u16_at(resources, 12) + u16_at(resources, 14);
    let kinds: Vec<usize> = (0..count).map(|i| u32_at(resources, 16 + i * 8)).collect();
    for kind in [3, 14, 24] {
        assert!(kinds.contains(&kind), "sin el recurso {kind}: {kinds:?}");
    }
}

/// Una carpeta que se borra al soltarla.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn una_dll_al_lado_del_programa_no_se_carga() {
    let folder =
        Folder(std::env::temp_dir().join(format!("ReWALL-test-dll-{}", std::process::id())));
    std::fs::create_dir_all(&folder.0).unwrap();
    let copy = folder.0.join("rewall-ui.exe");
    std::fs::copy(PROGRAM, &copy).unwrap();
    // Cada DLL que importa, y algunas que Windows carga por su cuenta, como basura: si se cargara una, el
    // programa no arrancaría.
    let mut planted = Pe::read(&copy).imports();
    planted.extend(
        [
            "dwmapi.dll",
            "uxtheme.dll",
            "uiautomationcore.dll",
            "version.dll",
            "textshaping.dll",
        ]
        .map(str::to_owned),
    );
    for name in &planted {
        let name = name.to_ascii_lowercase();
        // Los nombres `api-ms-*` no son archivos: los resuelve Windows.
        if !name.starts_with("api-ms-") {
            std::fs::write(folder.0.join(name), b"no es una DLL").unwrap();
        }
    }
    let status = Command::new(&copy).arg("--check").status().unwrap();
    assert!(status.success(), "{status:?} con {planted:?}");
}

/// Un proceso aislado (integridad baja) puede hacer que Windows arranque la interfaz para un aviso, también
/// con integridad baja: no podría hablar con el servicio y se quedaría con la instancia única, así que la de
/// verdad no arrancaría. No debe arrancar.
#[test]
fn con_integridad_baja_no_arranca() {
    let folder =
        Folder(std::env::temp_dir().join(format!("ReWALL-test-baja-{}", std::process::id())));
    std::fs::create_dir_all(&folder.0).unwrap();
    let copy = folder.0.join("rewall-ui.exe");
    std::fs::copy(PROGRAM, &copy).unwrap();
    // Con la etiqueta baja en el programa, Windows lo ejecuta con integridad baja.
    let labelled = Command::new("icacls")
        .arg(&copy)
        .args(["/setintegritylevel", "low"])
        .output()
        .unwrap();
    assert!(labelled.status.success(), "{labelled:?}");

    let mut ui = Command::new(&copy).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = ui.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = ui.kill();
            let _ = ui.wait();
            panic!("sigue en marcha con integridad baja");
        }
        thread::sleep(Duration::from_millis(100));
    };
    // Con 1, no con 0: con otra interfaz abierta saldría con 0 y esto no comprobaría nada.
    assert_eq!(status.code(), Some(1), "{status:?}");
}
