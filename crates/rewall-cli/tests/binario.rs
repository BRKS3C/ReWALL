//! `rewall.exe` sale en el idioma de Windows (R42). Vale en cualquier PC (R41): lo que se espera es
//! el idioma que da Windows en el que se ejecuta, no el de un PC concreto. Está aquí, y no en
//! `tests/`, porque solo los tests de este crate saben dónde está su binario.

#![allow(clippy::expect_used, reason = "son tests")]

use std::process::{Command, Output};

use rewall_cli::{LiveSystem, exit, run};
use rewall_model::Lang;

fn rewall(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rewall"))
        .args(args)
        .output()
        .expect("se lanza rewall.exe")
}

/// Lo mismo, dentro de este proceso y en un idioma fijo.
fn in_lang(lang: Lang, args: &[&str]) -> (u8, Vec<u8>, Vec<u8>) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(
        args.iter().map(Into::into),
        &mut out,
        &mut err,
        &LiveSystem::with_lang(lang),
    );
    (code, out, err)
}

#[test]
fn rewall_exe_sale_en_el_idioma_de_windows() {
    let windows = rewall_sys::ui_lang();
    let other = windows.pick(Lang::En, Lang::Es);
    for (args, wanted) in [(&["--help"][..], exit::OK), (&["why"], exit::USAGE)] {
        let real = rewall(args);
        assert_eq!(real.status.code(), Some(i32::from(wanted)), "{args:?}");
        let (code, out, err) = in_lang(windows, args);
        assert_eq!(code, wanted);
        assert_eq!((&real.stdout, &real.stderr), (&out, &err), "{args:?}");
        // Y no en el otro: los dos idiomas son distintos.
        let (code, out, err) = in_lang(other, args);
        assert_eq!(code, wanted, "el código no depende del idioma");
        assert_ne!((&real.stdout, &real.stderr), (&out, &err), "{args:?}");
    }
}

#[path = "../../../tests/support/pe.rs"]
mod pe;

/// R41: el `.exe` publicado arranca en cualquier Windows 10 22H2 u 11, también recién instalado.
#[test]
fn arranca_en_un_windows_limpio() {
    let program = std::path::Path::new(env!("CARGO_BIN_EXE_rewall"));
    assert_eq!(pe::Pe::read(program).redistributables(), [""; 0]);
}

/// F-a6a5e5ce42: las DLL que importa salen solo de System32, también con otras en su carpeta.
#[test]
fn regresion_las_dll_que_importa_solo_salen_de_system32() {
    let pe = pe::Pe::read(std::path::Path::new(env!("CARGO_BIN_EXE_rewall")));
    let (config, _) = pe.directory(10).expect("configuración de carga");
    // `DependentLoadFlags` de `IMAGE_LOAD_CONFIG_DIRECTORY64`: `LOAD_LIBRARY_SEARCH_SYSTEM32`.
    assert_eq!(pe::u16_at(&pe.bytes, config + 0x4E), 0x800);
}

/// Una carpeta que se borra al soltarla.
struct Folder(std::path::PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// F-a6a5e5ce42: se ejecuta elevado, así que una DLL dejada a su lado no se puede cargar nunca.
#[test]
fn regresion_una_dll_al_lado_de_rewall_no_se_carga() {
    let folder =
        Folder(std::env::temp_dir().join(format!("ReWALL-test-dll-cli-{}", std::process::id())));
    std::fs::create_dir_all(&folder.0).expect("carpeta");
    let copy = folder.0.join("rewall.exe");
    std::fs::copy(env!("CARGO_BIN_EXE_rewall"), &copy).expect("copia");
    // Cada DLL que importa, y algunas que Windows carga por su cuenta, como basura: si se cargara
    // una, el programa no arrancaría o la orden fallaría.
    let mut planted = pe::Pe::read(&copy).imports();
    planted.extend(["version.dll", "cryptsp.dll", "crypt32.dll"].map(str::to_owned));
    for name in &planted {
        let name = name.to_ascii_lowercase();
        // Los nombres `api-ms-*` no son archivos: los resuelve Windows.
        if !name.starts_with("api-ms-") {
            std::fs::write(folder.0.join(name), b"no es una DLL").expect("DLL de mentira");
        }
    }
    for args in [&["--help"][..], &["status"]] {
        let wanted = rewall(args).status.code();
        let status = Command::new(&copy)
            .args(args)
            .output()
            .expect("copia")
            .status;
        assert_eq!(status.code(), wanted, "{args:?} con {planted:?}");
    }
}
