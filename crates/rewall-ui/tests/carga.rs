//! De dónde carga sus DLL `rewall-ui.exe` (D26): solo de System32. Lanzada a través de un enlace, Windows
//! las buscaría en la carpeta del enlace, que otro puede cambiar, y el servicio la acepta como la interfaz.

// Un test: si algo no es lo que se espera, que falle.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const PROGRAM: &str = env!("CARGO_BIN_EXE_rewall-ui");

#[path = "../../../tests/support/pe.rs"]
mod pe;
use pe::{Pe, u16_at, u32_at};

/// R41: el `.exe` publicado arranca en cualquier Windows 10 22H2 u 11, también recién instalado.
#[test]
fn arranca_en_un_windows_limpio() {
    assert_eq!(Pe::read(Path::new(PROGRAM)).redistributables(), [""; 0]);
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
