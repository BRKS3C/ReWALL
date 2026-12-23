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
