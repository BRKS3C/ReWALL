//! La CLI con el servicio en marcha (prompt 29): `rewall log`, y `status` y `why` sin administrador.
//! Lo que se espera sale del prompt 29 y de `PLANS.md` ("CLI (fase 1)", R17 y R30), no del código.
//!
//! El servicio es falso ([`Served`]); el PC, el de `cli`.

use rewall_cli::{System, exit};
use rewall_diag::{
    HistoryProblem, HistoryStatus, Query, StateSource, explain_program, status_report,
};
use rewall_ipc::{BlockEntry, BlockId, QueryRequest, Refusal};
use rewall_model::{FolderProblem, Lang, UtcTime};
use serde_json::Value;

use crate::cli::{FakeSystem, STATE, Served, rewall};
use crate::diag_amwall::{AfterUninstall, CURL_NT, JAVA_NT, SNAP};

fn entry(id: u32, nt_path: &str, count: u64, muted: bool) -> BlockEntry {
    let diagnosis = explain_program(&SNAP, &Query::outbound_tcp(nt_path), &AfterUninstall);
    let time = UtcTime::from_unix_seconds(1_797_897_600 + i64::from(id));
    BlockEntry {
        id: BlockId(u64::from(id)),
        diagnosis,
        count,
        first_seen: time,
        last_seen: time,
        muted,
    }
}

const HIDDEN: &str = r"\device\harddiskvolume2\users\usuario\juego raro\lanzador.exe";

fn served() -> Served {
    let status = status_report(&SNAP, &AfterUninstall, StateSource::Live);
    Served {
        history: vec![
            entry(3, JAVA_NT, 5, false),
            entry(2, CURL_NT, 1, true),
            entry(1, HIDDEN, 2, false),
        ],
        status: Some(status),
        ..Served::default()
    }
}

/// Sin administrador y con el servicio en marcha.
fn user(served: Served) -> FakeSystem {
    FakeSystem {
        served: Some(served),
        ..FakeSystem::default()
    }
}

fn asked(sys: &FakeSystem) -> Vec<QueryRequest> {
    sys.served
        .as_ref()
        .map(|served| served.asked.borrow().clone())
        .unwrap_or_default()
}

/// Nada se ha leído de WFP: todo lo ha dado el servicio.
fn nothing_read(sys: &FakeSystem) {
    assert!(sys.reads.borrow().is_empty(), "{:?}", sys.reads.borrow());
}

#[test]
fn log_necesita_el_servicio() {
    for sys in [FakeSystem::default(), FakeSystem::admin()] {
        let run = rewall(&sys, &["log"]);
        assert_eq!(run.code, exit::ERROR);
        assert!(run.err.contains("servicio"), "{}", run.err);
        assert!(run.out.is_empty(), "{}", run.out);
    }
}

#[test]
fn log_ensena_el_historial_sin_administrador() {
    let sys = user(served());
    let run = rewall(&sys, &["log"]);
    assert_eq!((run.code, run.err.as_str()), (exit::OK, ""));
    for part in [
        "java.exe",
        "curl.exe",
        "lanzador.exe",
        "silenciado",
        "servicio",
    ] {
        assert!(run.out.contains(part), "{part}: {}", run.out);
    }
    // El más reciente, primero.
    let at = |name: &str| run.out.find(name).expect(name);
    assert!(at("java.exe") < at("curl.exe") && at("curl.exe") < at("lanzador.exe"));
    nothing_read(&sys);
}

#[test]
fn log_de_un_programa_solo_ensena_los_suyos() {
    for program in [
        "java",
        "java.exe",
        r"C:\Program Files\Java\jdk-21\bin\java.exe",
        JAVA_NT,
    ] {
        let run = rewall(&user(served()), &["log", program]);
        assert_eq!(run.code, exit::OK, "{program}: {}", run.err);
        assert!(run.out.contains("java.exe"), "{program}: {}", run.out);
        assert!(!run.out.contains("curl.exe"), "{program}: {}", run.out);
    }
    let run = rewall(&user(served()), &["log", "nada.exe"]);
    assert_eq!(run.code, exit::OK);
    assert!(run.out.contains("nada.exe"), "{}", run.out);
    assert!(!run.out.contains("java.exe"), "{}", run.out);
}

#[test]
fn log_en_json() {
    let run = rewall(&user(served()), &["log", "--json"]);
    assert_eq!(run.code, exit::OK, "{}", run.err);
    let json: Value = serde_json::from_str(&run.out).expect("es JSON");
    assert_eq!(json["source"], "service");
    let entries = json["entries"].as_array().expect("lista");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["count"], 5);
    assert_eq!(entries[1]["muted"], true);
    assert_eq!(entries[0]["diagnosis"]["program"]["nt_path"], JAVA_NT);
}

#[test]
fn log_junta_todas_las_paginas() {
    let sys = user(Served {
        page: 1,
        ..served()
    });
    let run = rewall(&sys, &["log"]);
    assert_eq!(run.code, exit::OK, "{}", run.err);
    for name in ["java.exe", "curl.exe", "lanzador.exe"] {
        assert!(run.out.contains(name), "{name}: {}", run.out);
    }
    assert_eq!(asked(&sys).len(), 3);
}

#[test]
fn log_en_ingles() {
    let sys = FakeSystem {
        lang: Some(Lang::En),
        ..user(served())
    };
    let run = rewall(&sys, &["log"]);
    assert_eq!(run.code, exit::OK, "{}", run.err);
    assert!(run.out.contains("service"), "{}", run.out);
    assert!(run.out.contains("muted"), "{}", run.out);
}

#[test]
fn status_pregunta_al_servicio_y_dice_si_el_historial_no_se_guarda() {
    let mut server = served();
    let history = HistoryStatus {
        problem: Some(HistoryProblem::Folder {
            why: FolderProblem::ForeignOwner,
        }),
        damaged: 0,
        lost: 0,
    };
    if let Some(status) = &mut server.status {
        status.history = Some(history.clone());
    }
    let sys = user(server);
    let run = rewall(&sys, &["status"]);
    assert_eq!((run.code, run.err.as_str()), (exit::OK, ""));
    assert!(run.out.contains("servicio de ReWALL"), "{}", run.out);
    assert!(run.out.contains("amwall"), "{}", run.out);
    let why = FolderProblem::ForeignOwner.text(Lang::Es);
    let flat = crate::cli::flat(&run.out);
    assert!(flat.contains(&crate::cli::flat(&why)), "{}", run.out);
    nothing_read(&sys);

    let run = rewall(&sys, &["status", "--json"]);
    let json: Value = serde_json::from_str(&run.out).expect("es JSON");
    assert_eq!(json["source"]["kind"], "service");
}

#[test]
fn why_pregunta_al_servicio_sin_administrador() {
    let sys = user(served());
    let run = rewall(&sys, &["why", "java", "--udp", "--to", "192.0.2.1:53"]);
    assert_eq!(run.code, exit::OK, "{}", run.err);
    assert!(run.out.contains("amwall"), "{}", run.out);
    assert!(run.out.contains("servicio de ReWALL"), "{}", run.out);
    nothing_read(&sys);
    let explain = asked(&sys)
        .into_iter()
        .find_map(|query| match query {
            QueryRequest::Explain(request) => Some(request),
            _ => None,
        })
        .expect("pide la explicación");
    assert_eq!(explain.program.as_text(), JAVA_NT);
    let query = explain.to_query();
    assert_eq!(query.ip_protocol, Some(17));
    assert_eq!(query.remote_port, Some(53));
}

#[test]
fn why_encuentra_un_programa_por_el_historial() {
    let sys = user(served());
    let run = rewall(&sys, &["why", "lanzador"]);
    assert_eq!(run.code, exit::OK, "{}", run.err);
    assert!(run.out.contains("lanzador.exe"), "{}", run.out);
}

#[test]
fn why_last_usa_el_historial_del_servicio() {
    let sys = user(served());
    let run = rewall(&sys, &["why", "--last"]);
    assert_eq!(run.code, exit::OK, "{}", run.err);
    for part in ["java.exe", "curl.exe", "amwall", "historial", "servicio"] {
        assert!(run.out.contains(part), "{part}: {}", run.out);
    }
    nothing_read(&sys);

    let run = rewall(&sys, &["why", "--last", "curl", "--json"]);
    assert_eq!(run.code, exit::OK, "{}", run.err);
    let json: Value = serde_json::from_str(&run.out).expect("es JSON");
    assert_eq!(json["source"], "service");
    assert_eq!(json["relevant"].as_array().map(Vec::len), Some(1));
}

#[test]
fn con_una_copia_no_se_pregunta_al_servicio() {
    let sys = user(served());
    for args in [
        &["status", "--state", STATE][..],
        &["why", "java", "--state", STATE],
    ] {
        let run = rewall(&sys, args);
        assert_eq!(run.code, exit::OK, "{}", run.err);
    }
    assert!(asked(&sys).is_empty());
}

#[test]
fn si_el_servicio_no_contesta_se_avisa_y_se_hace_sin_el() {
    let broken = || Served {
        failed: Some("se ha cortado".to_owned()),
        ..served()
    };
    let refusing = || Served {
        refuse: Some(Refusal::Busy),
        ..served()
    };
    for server in [broken(), refusing()] {
        let sys = FakeSystem {
            served: Some(server),
            ..FakeSystem::admin()
        };
        for args in [&["status"][..], &["why", "java"]] {
            let run = rewall(&sys, args);
            assert_eq!(run.code, exit::OK, "{}", run.err);
            assert!(run.err.contains("sin él"), "{}", run.err);
            assert!(run.out.contains("amwall"), "{}", run.out);
        }
    }
    let run = rewall(&user(broken()), &["status"]);
    assert_eq!(run.code, exit::NEEDS_ADMIN);
}

#[test]
fn sin_servicio_nada_cambia() {
    let sys = FakeSystem::default();
    assert_eq!(sys.ask_service(&QueryRequest::Status).ok(), None);
    assert_eq!(rewall(&sys, &["status"]).code, exit::NEEDS_ADMIN);
    assert_eq!(rewall(&sys, &["why", "java"]).code, exit::NEEDS_ADMIN);
}
