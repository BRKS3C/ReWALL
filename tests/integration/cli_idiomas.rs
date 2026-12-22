//! La CLI en los dos idiomas (prompt 19; R42 y D9 en `PLANS.md`): lo que imprime `rewall` sale en el
//! idioma que da el sistema ([`rewall_cli::System::lang`]). Lo que esperan sale del prompt 19 y de
//! la especificación, no del código: los golden en inglés se escribieron a mano, a partir de los
//! españoles, antes que el código.
//!
//! El español, frase a frase, lo comprueba `cli.rs`; aquí, que cada salida y cada código de salida
//! existe en los dos idiomas y que no se mezclan.

use std::ffi::OsString;

use rewall_cli::{SystemError, exit};
use rewall_model::Lang;

use crate::cli::{FakeSystem, Outcome, STATE, flat, gone_drop, inbound_noise, java_drop, rewall};
use crate::cli_json;
use crate::golden::assert_golden;

fn pc(lang: Lang) -> FakeSystem {
    FakeSystem {
        lang: Some(lang),
        ..FakeSystem::default()
    }
}

fn admin(lang: Lang) -> FakeSystem {
    FakeSystem {
        lang: Some(lang),
        ..FakeSystem::admin()
    }
}

/// Lo que dice `rewall` en un idioma no lleva los signos del otro: el español cita con « » y abre
/// las preguntas y las exclamaciones; el inglés cita con “ ”.
#[track_caller]
fn assert_only(lang: Lang, r: &Outcome) {
    let other: &[char] = lang.pick(&['“', '”'], &['«', '»', '¿', '¡']);
    for text in [&r.out, &r.err] {
        assert!(!text.contains(other), "{lang:?}: {text}");
    }
}

/// Ejecuta la orden en los dos idiomas y comprueba el código de salida y lo que dice en cada uno.
#[track_caller]
fn both(sys: impl Fn(Lang) -> FakeSystem, args: &[&str], code: u8, es: &str, en: &str) {
    for (lang, wanted) in [(Lang::Es, es), (Lang::En, en)] {
        let r = rewall(&sys(lang), args);
        assert_eq!(r.code, code, "{lang:?} {args:?}: {}", r.err);
        // Lo que falla va por la salida de errores, y lo demás, por la normal.
        let (text, empty) = if code == exit::OK {
            (&r.out, &r.err)
        } else {
            (&r.err, &r.out)
        };
        assert!(empty.is_empty(), "{lang:?} {args:?}: {empty}");
        assert!(flat(text).contains(wanted), "falta «{wanted}» en:\n{text}");
        assert_only(lang, &r);
    }
}

// --- Las salidas enteras ------------------------------------------------------------------------

#[test]
fn why_y_status_en_ingles_son_los_golden() {
    for (args, golden) in [
        (
            &["why", "java.exe", "--state", STATE][..],
            "cli/why-java.en.txt",
        ),
        (
            &["why", "curl.exe", "--state", STATE],
            "cli/why-curl.en.txt",
        ),
        (&["status", "--state", STATE], "cli/status.en.txt"),
    ] {
        let r = rewall(&pc(Lang::En), args);
        assert_eq!(r.code, exit::OK, "{}", r.err);
        assert!(r.err.is_empty(), "{}", r.err);
        assert_golden(golden, &r.out);
    }
}

/// La ayuda dice lo mismo en los dos idiomas: las mismas órdenes, opciones y códigos de salida, en
/// el mismo orden.
#[test]
fn la_ayuda_tiene_lo_mismo_en_los_dos_idiomas() {
    let help = |lang| {
        let r = rewall(&pc(lang), &["--help"]);
        assert_eq!(r.code, exit::OK);
        assert_only(lang, &r);
        r.out
    };
    let (es, en) = (help(Lang::Es), help(Lang::En));
    for (text, wanted) in [
        (&es, ["Uso:", "Órdenes:", "Opciones:", "Códigos de salida:"]),
        (&en, ["Usage:", "Commands:", "Options:", "Exit codes:"]),
    ] {
        for part in wanted {
            assert!(text.contains(part), "falta «{part}» en:\n{text}");
        }
    }
    assert!(es.contains("rewall why <programa>"), "{es}");
    assert!(en.contains("rewall why <program> "), "{en}");

    // Lo que empieza cada entrada: la orden, la opción o el código, a dos espacios del borde.
    let entries = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
            .filter_map(|l| l.split_whitespace().next())
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(entries(&es), entries(&en));
    for code in 0..=5 {
        assert!(entries(&en).contains(&code.to_string()), "código {code}");
    }
    let options = |text: &str| -> Vec<String> {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .filter(|w| w.starts_with("--") && w.len() > 2)
            .map(str::to_owned)
            .collect()
    };
    let unique = |text: &str| {
        options(text)
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(unique(&es), unique(&en));
    for text in [&es, &en] {
        for line in text.lines() {
            assert!(line.chars().count() <= 100, "línea larga: {line}");
        }
    }
}

// --- Cada código de salida ----------------------------------------------------------------------

#[test]
fn codigo_0_hecho() {
    both(
        pc,
        &["why", "java", "--state", STATE],
        exit::OK,
        "(java.exe) no tiene internet.",
        "(java.exe) has no internet access.",
    );
    both(
        admin,
        &["status"],
        exit::OK,
        "Estado de WFP en este PC.",
        "WFP state on this PC.",
    );
}

#[test]
fn codigo_1_no_se_pudo_leer() {
    // La copia no existe: el motivo es de `rewall-sys`.
    both(
        pc,
        &["status", "--state", "fixtures/no-existe.xml"],
        exit::ERROR,
        "rewall: no se pudo leer la copia de netsh (no-existe.xml): no existe",
        "rewall: could not read the netsh copy (no-existe.xml): it does not exist",
    );
    // No es una copia de netsh: el motivo es de `rewall-netsh`.
    both(
        pc,
        &["status", "--state", "Cargo.toml"],
        exit::ERROR,
        "rewall: no se pudo leer la copia de netsh (Cargo.toml): no hay ningún elemento raíz",
        "rewall: could not read the netsh copy (Cargo.toml): there is no root element",
    );
    // Falla la API de WFP: qué función, qué código y el texto de Windows, tal como lo da.
    let fails = |lang| FakeSystem {
        wfp_fails: Some(SystemError::Api {
            call: "FwpmFilterEnum0".into(),
            code: 0x8032_000D,
            message: "Texto de Windows.".into(),
        }),
        ..admin(lang)
    };
    both(
        fails,
        &["status"],
        exit::ERROR,
        "rewall: no se pudo leer el estado de WFP: FwpmFilterEnum0 devolvió 0x8032000D (Texto de \
         Windows.)",
        "rewall: could not read the WFP state: FwpmFilterEnum0 returned 0x8032000D (Texto de \
         Windows.)",
    );
    let too_large = |lang| FakeSystem {
        wfp_fails: Some(SystemError::TooLarge { max_mib: 256 }),
        ..admin(lang)
    };
    both(
        too_large,
        &["why", "java"],
        exit::ERROR,
        "el estado de WFP pasa de 256 MiB y no se lee entero",
        "the WFP state is larger than 256 MiB and is not read in full",
    );
    let disabled = |lang| FakeSystem {
        wfp_fails: Some(SystemError::EventsDisabled),
        ..admin(lang)
    };
    both(
        disabled,
        &["why", "--last"],
        exit::ERROR,
        "WFP no está registrando los descartes",
        "WFP is not recording drops",
    );
}

#[test]
fn codigo_2_uso_incorrecto() {
    for (args, es, en) in [
        (
            &["borrar"][..],
            "orden desconocida: «borrar». Las órdenes son why y status",
            "unknown command: “borrar”. The commands are why and status",
        ),
        (
            &["why"],
            "falta el programa: rewall why <programa>",
            "the program is missing: rewall why <program>",
        ),
        (
            &["why", "x", "--nada"],
            "opción desconocida: --nada",
            "unknown option: --nada",
        ),
        (
            &["why", "-x"],
            "opción desconocida: -x. Si es el nombre del programa, ponlo después de --",
            "unknown option: -x. If it is the name of the program, put it after --",
        ),
        (
            &["why", "x", "--json=1"],
            "--json no lleva valor",
            "--json does not take a value",
        ),
        (
            &["why", "x", "--to"],
            "--to necesita una IP, con o sin puerto",
            "--to needs an IP address, with or without a port",
        ),
        (
            &["why", "x", "--to", "example.com"],
            "y no «example.com». ReWALL no resuelve nombres: no consulta la red",
            "not “example.com”. ReWALL does not resolve names: it does not use the network",
        ),
        (
            &["status", "--state"],
            "--state necesita la ruta de una copia de netsh wfp show state",
            "--state needs the path of a netsh wfp show state copy",
        ),
        // Vacío es lo mismo que no ponerlo, también como argumento aparte.
        (
            &["status", "--state", ""],
            "--state necesita la ruta de una copia de netsh wfp show state",
            "--state needs the path of a netsh wfp show state copy",
        ),
        (
            &["why", "x", "--tcp", "--udp"],
            "--tcp y --udp no van juntos: elige uno",
            "--tcp and --udp cannot be used together: choose one",
        ),
        (
            &["why", "--last", "--watch"],
            "--last y --watch no van juntos: elige uno",
            "--last and --watch cannot be used together: choose one",
        ),
        (
            &["why", "a", "b"],
            "sobra «b»: why explica un programa cada vez",
            "“b” is one too many: why explains one program at a time",
        ),
        (
            &["why", "--last", "--state", "s.xml"],
            "--last lee los eventos de este PC y no admite --state",
            "--last reads the events of this PC and does not accept --state",
        ),
        (
            &["why", "--watch", "--udp"],
            "--to, --tcp y --udp son para rewall why <programa>, no para --watch",
            "--to, --tcp and --udp are for rewall why <program>, not for --watch",
        ),
        (
            &["status", "java"],
            "status no lleva programa (sobra «java»)",
            "status does not take a program (“java” is one too many)",
        ),
        (
            &["status", "--details"],
            "--details es para why, no para status",
            "--details is for why, not for status",
        ),
        (
            &["service"],
            "service instala o quita ReWALL: rewall service install",
            "service installs or removes ReWALL: rewall service install",
        ),
        (
            &["service", "install", "--json"],
            "service no lleva nada más (sobra «--json»)",
            "service does not take anything else (“--json” is one too many)",
        ),
    ] {
        both(pc, args, exit::USAGE, es, en);
        both(
            pc,
            args,
            exit::USAGE,
            "Para ver la ayuda: rewall --help",
            "To see the help: rewall --help",
        );
    }
}

#[test]
fn codigo_3_hace_falta_administrador() {
    for args in [
        &["why", "java"][..],
        &["status"],
        &["why", "--last"],
        &["why", "--watch"],
    ] {
        both(
            pc,
            args,
            exit::NEEDS_ADMIN,
            "rewall necesita una consola de administrador para leer WFP de este PC.",
            "rewall needs an administrator console to read WFP on this PC.",
        );
    }
}

#[test]
fn codigo_4_no_se_encontro_el_programa() {
    both(
        pc,
        &["why", "noexiste", "--state", STATE],
        exit::NOT_FOUND,
        "no se encontró ningún programa que se llame noexiste.exe",
        "no program called noexiste.exe was found",
    );
    both(
        pc,
        &["why", r"C:\no\existe.exe", "--state", STATE],
        exit::NOT_FOUND,
        r"«C:\no\existe.exe» no existe en este PC",
        r"“C:\no\existe.exe” does not exist on this PC",
    );
    // La sugerencia de cuando es una copia.
    both(
        pc,
        &["why", "noexiste", "--state", STATE],
        exit::NOT_FOUND,
        "Con --state también puedes pasar la ruta NT que sale en la copia",
        "With --state you can also give the NT path shown in the copy",
    );
    both(
        admin,
        &["why", "--last", r"C:\no\existe.exe"],
        exit::NOT_FOUND,
        r"«C:\no\existe.exe» no existe en este PC: pasa su nombre",
        r"“C:\no\existe.exe” does not exist on this PC: give its name",
    );
}

#[test]
fn codigo_5_hay_varios_programas() {
    both(
        pc,
        &["why", "chrome.exe", "--state", STATE],
        exit::AMBIGUOUS,
        "rewall: hay varios programas que se llaman chrome.exe:",
        "rewall: there are several programs called chrome.exe:",
    );
    both(
        pc,
        &["why", "chrome.exe", "--state", STATE],
        exit::AMBIGUOUS,
        "Elige uno con su ruta, por ejemplo: rewall why ",
        "Choose one by its path, for example: rewall why ",
    );
    let r = rewall(&pc(Lang::En), &["why", "chrome.exe", "--state", STATE]);
    assert!(r.err.contains("  (in the WFP rules)\n"), "{}", r.err);
}

// --- why --last, why --watch y las notas de why --------------------------------------------------

#[test]
fn why_last_en_ingles() {
    let sys = FakeSystem {
        events: vec![inbound_noise(), java_drop(), inbound_noise(), java_drop()],
        ..admin(Lang::En)
    };
    let r = rewall(&sys, &["why", "--last"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_only(Lang::En, &r);
    let text = flat(&r.out);
    for wanted in [
        "WFP log: 4 events. 2 drops that matter and 2 noise drops.",
        "── 2 drops, on 2026-12-18 16:56:54 UTC ──",
        "(java.exe) has no internet access.",
        "Hidden: 2 noise drops (inbound and without a program). To see them, grouped: rewall why \
         --last --details",
        "The WFP log only keeps the last 100-150 events and is emptied on restart",
    ] {
        assert!(text.contains(wanted), "falta «{wanted}» en:\n{}", r.out);
    }

    let r = rewall(&sys, &["why", "--last", "--details"]);
    let text = flat(&r.out);
    assert!(text.contains("Noise, grouped"), "{}", r.out);
    assert!(
        text.contains("2 × inbound and without a program, filter “"),
        "{}",
        r.out
    );

    let r = rewall(&sys, &["why", "--last", "curl"]);
    let text = flat(&r.out);
    assert!(
        text.contains("WFP log: 4 events. 0 drops from curl that matter and 0 noise drops."),
        "{}",
        r.out
    );
    assert!(text.contains("No drops from curl to explain"), "{}", r.out);

    // En inglés, el singular también concuerda con el verbo.
    let sys = FakeSystem {
        events: vec![java_drop()],
        ..admin(Lang::En)
    };
    let r = rewall(&sys, &["why", "--last"]);
    assert!(
        flat(&r.out).contains("WFP log: 1 event. 1 drop that matters and 0 noise drops."),
        "{}",
        r.out
    );
}

/// Los bloques juntos de filtros que ya no existen (caso G, prompt 20).
#[test]
fn los_filtros_que_ya_no_existen_en_ingles() {
    let sys = FakeSystem {
        events: vec![gone_drop(999_001, 1), gone_drop(999_002, 2)],
        ..admin(Lang::En)
    };
    let r = rewall(&sys, &["why", "--last"]);
    assert_only(Lang::En, &r);
    assert!(
        flat(&r.out).contains(
            "These 2 drops are from 2 filters that no longer exist: the latest one is explained \
             here."
        ),
        "{}",
        r.out
    );
    let sys = FakeSystem {
        events: (0..100).map(|i| gone_drop(999_000 + i, i)).collect(),
        ..admin(Lang::En)
    };
    let r = rewall(&sys, &["why", "--last"]);
    assert_only(Lang::En, &r);
    assert!(
        flat(&r.out).contains("These 100 drops are from more than 64 filters that no longer exist"),
        "{}",
        r.out
    );
    let sys = admin(Lang::En);
    sys.watch
        .replace(vec![gone_drop(999_001, 1), gone_drop(999_002, 2)]);
    let r = rewall(&sys, &["why", "--watch"]);
    assert_only(Lang::En, &r);
    assert!(
        flat(&r.out)
            .contains("java.exe again (2 drops in total from 2 filters that no longer exist, from"),
        "{}",
        r.out
    );
}

#[test]
fn why_watch_en_ingles() {
    let sys = FakeSystem {
        collecting: Some(false),
        lost: 3,
        ..admin(Lang::En)
    };
    sys.watch
        .replace(vec![inbound_noise(), java_drop(), java_drop()]);
    let r = rewall(&sys, &["why", "--watch", "--details"]);
    assert_eq!(r.code, exit::OK, "{}", r.err);
    assert_only(Lang::En, &r);
    let out = flat(&r.out);
    for wanted in [
        "Noise: 1 × inbound and without a program",
        "(java.exe) has no internet access.",
        "· java.exe again (2 drops in total, on ",
    ] {
        assert!(out.contains(wanted), "falta «{wanted}» en:\n{}", r.out);
    }
    let err = flat(&r.err);
    for wanted in [
        "Warning: WFP is not recording drops (event collection is off)",
        "Watching for drops. Press Ctrl+C to exit.",
        "Subscription canceled. 2 drops that matter and 1 noise drop.",
        "3 drops did not fit in the queue and were lost.",
    ] {
        assert!(err.contains(wanted), "falta «{wanted}» en:\n{}", r.err);
    }
}

#[test]
fn las_notas_de_why_salen_en_los_dos_idiomas() {
    let tool = |lang| {
        let mut drop = java_drop();
        drop.app_id = Some(r"\device\harddiskvolume2\users\public\tool.exe".into());
        FakeSystem {
            events: vec![drop],
            ..admin(lang)
        }
    };
    both(
        tool,
        &["why", "tool"],
        exit::OK,
        "Se eligió por su nombre entre los descartes recientes, no en el PATH ni en App Paths",
        "It was chosen by its name from the recent drops, not from the PATH or App Paths",
    );
    both(
        tool,
        &["why", "tool"],
        exit::OK,
        "En el registro de WFP hay 1 descarte reciente de este programa: rewall why --last tool",
        "The WFP log has 1 recent drop from this program: rewall why --last tool",
    );
}

#[test]
fn las_notas_del_json_salen_en_el_idioma_de_windows() {
    for (lang, wanted) in [
        (
            Lang::Es,
            "Se ha analizado una copia del estado de WFP («state.xml»)",
        ),
        (
            Lang::En,
            "A copy of the WFP state (“state.xml”) was analyzed",
        ),
    ] {
        let r = rewall(&pc(lang), &["why", "java", "--json", "--state", STATE]);
        let json: serde_json::Value = serde_json::from_str(&r.out).expect("JSON");
        let notes = json["notes"].as_array().expect("las notas");
        assert!(
            notes
                .iter()
                .any(|n| n.as_str().is_some_and(|n| n.starts_with(wanted))),
            "{notes:?}"
        );
    }
}

// --- status: la recogida de eventos --------------------------------------------------------------

#[test]
fn la_recogida_de_eventos_se_dice_en_los_dos_idiomas() {
    both(
        admin,
        &["status"],
        exit::OK,
        "Activa: WFP registra los descartes, y rewall why --last puede explicarlos.",
        "On: WFP records drops, and rewall why --last can explain them.",
    );
    both(
        |lang| FakeSystem {
            keywords: 0x4,
            ..admin(lang)
        },
        &["status"],
        exit::OK,
        "con palabras clave que no son las de fábrica (CAPABILITY_DROP)",
        "with keywords that are not the default ones (CAPABILITY_DROP)",
    );
    both(
        |lang| FakeSystem {
            collecting: Some(false),
            ..admin(lang)
        },
        &["status"],
        exit::OK,
        "APAGADA: WFP no registra los descartes",
        "OFF: WFP does not record drops",
    );
    // No se sabe: porque WFP no lo dice o porque falla.
    for (collecting, collection_fails, es, en) in [
        (
            None,
            None,
            "No se pudo comprobar: WFP no dio el valor de la opción.",
            "Could not be checked: WFP did not give the value of the option.",
        ),
        (
            Some(true),
            Some(SystemError::AccessDenied),
            "No se pudo comprobar: acceso denegado: hace falta ser administrador.",
            "Could not be checked: access denied: administrator rights are needed.",
        ),
        (
            Some(true),
            Some(SystemError::Api {
                call: "FwpmEngineGetOption0".into(),
                code: 0x8032_0001,
                message: String::new(),
            }),
            "No se pudo comprobar: FwpmEngineGetOption0 devolvió 0x80320001.",
            "Could not be checked: FwpmEngineGetOption0 returned 0x80320001.",
        ),
    ] {
        let sys = |lang| FakeSystem {
            collecting,
            collection_fails: collection_fails.clone(),
            ..admin(lang)
        };
        both(sys, &["status"], exit::OK, es, en);
        // En el JSON, el motivo es el mismo texto, y lo demás se lee igual.
        for (lang, text) in [(Lang::Es, es), (Lang::En, en)] {
            let r = rewall(&sys(lang), &["status", "--json"]);
            let json: serde_json::Value = serde_json::from_str(&r.out).expect("JSON");
            assert_eq!(json["events"]["state"], "unknown");
            let reason = json["events"]["reason"].as_str().expect("un texto");
            assert!(text.contains(reason), "{reason} / {text}");
            cli_json::status(json);
        }
    }
}

/// El idioma lo da el sistema, no una variable global ni el entorno: dos ejecuciones seguidas con
/// idiomas distintos no se afectan.
#[test]
fn el_idioma_lo_da_el_sistema_en_cada_ejecucion() {
    let first_line = |lang| {
        let args: Vec<OsString> = vec!["status".into(), "--state".into(), STATE.into()];
        let (mut out, mut err) = (Vec::new(), Vec::new());
        rewall_cli::run(args, &mut out, &mut err, &pc(lang));
        let out = String::from_utf8(out).expect("UTF-8");
        out.lines().next().map(str::to_owned)
    };
    for _ in 0..2 {
        assert_eq!(
            first_line(Lang::En).as_deref(),
            Some("WFP state in the copy “state.xml”.")
        );
        assert_eq!(
            first_line(Lang::Es).as_deref(),
            Some("Estado de WFP de la copia «state.xml».")
        );
    }
}
