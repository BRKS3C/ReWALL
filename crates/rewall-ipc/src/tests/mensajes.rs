//! Ida y vuelta de cada mensaje.

use rewall_diag::{
    EventCollection, HistoryProblem, HistoryStatus, ProviderStatus, StateSource, StatusReport,
    SubLayerStatus, WeightTie,
};
use rewall_model::{FolderProblem, ProbeReason, WfpReason};

use super::*;
use crate::{
    BlockBrief, ExplainRequest, HistoryPage, IpcError, Notice, PageLimit, QueryRequest, Refusal,
    Request, Response, Target, Transport, client, server,
};

fn status() -> StatusReport {
    StatusReport {
        source: StateSource::Live,
        sublayers: vec![SubLayerStatus {
            key: key(2),
            name: "amwall".into(),
            weight: 0xFFFE,
            provider_key: None,
            filters: 700,
            owner: owner(),
            windows: false,
            above_windows: true,
            orphan: true,
        }],
        providers: vec![ProviderStatus {
            key: key(1),
            name: "amwall".into(),
            service_name: Some("amwall".into()),
            filters: 700,
            persistent_filters: 700,
            sublayers: vec![key(2)],
            top_weight: Some(0xFFFE),
            owner: owner(),
            orphan: true,
        }],
        ties: vec![WeightTie {
            weight: 1,
            sublayers: vec!["a".into(), "b".into()],
        }],
        top_windows_weight: Some(0x8000),
        ui_unheld: true,
        events: Some(EventCollection::Unknown {
            reason: WfpReason::Api {
                call: "FwpmEngineGetOption0".into(),
                code: 5,
                message: "Acceso denegado.".into(),
            },
        }),
        history: Some(HistoryStatus {
            problem: Some(HistoryProblem::Folder {
                why: FolderProblem::Unavailable {
                    reason: ProbeReason::ReparsePoint { tag: 7 },
                },
            }),
            damaged: 1,
            lost: u64::MAX,
        }),
        unchecked_owners: 1,
        uncached_answers: 2,
    }
}

fn queries() -> Vec<QueryRequest> {
    vec![
        QueryRequest::Status,
        QueryRequest::History {
            from: None,
            limit: PageLimit::MAX,
        },
        QueryRequest::History {
            from: Some(BlockId(u64::MAX)),
            limit: PageLimit::new(1).unwrap(),
        },
        QueryRequest::Explain(ExplainRequest {
            program: java(),
            transport: Transport::Tcp,
            to: None,
        }),
        QueryRequest::Explain(ExplainRequest {
            program: ProgramPath::new("\\device\\mup\\servidor\\ñ «x» \u{202e}.exe").unwrap(),
            transport: Transport::Udp,
            to: Some(Target {
                addr: addr("2001:db8::1"),
                port: Some(53),
            }),
        }),
        QueryRequest::Subscribe,
    ]
}

#[test]
fn las_consultas_van_y_vuelven() {
    let mut pipe = Vec::new();
    for query in queries() {
        client::send_query(&mut pipe, &query).unwrap();
    }
    let mut pipe = Cursor::new(pipe);
    for query in queries() {
        match server::read_request(&mut pipe).unwrap() {
            Some(Request::Query(read)) => assert_eq!(read, query),
            other => panic!("{other:?}"),
        }
    }
    assert!(server::read_request(&mut pipe).unwrap().is_none());
}

#[test]
fn las_respuestas_van_y_vuelven() {
    let responses = [
        Response::Status(Box::new(status())),
        Response::History(HistoryPage {
            entries: vec![entry(9), entry(4)],
            next: Some(BlockId(3)),
            skipped: 1,
        }),
        Response::History(HistoryPage::default()),
        Response::Explanation(Box::new(full_diagnosis())),
        Response::Subscribed,
        Response::Done,
    ];
    let refusals = Refusal::examples().into_iter().map(Response::Refused);
    let all: Vec<Response> = responses.into_iter().chain(refusals).collect();

    let mut pipe = Vec::new();
    for response in &all {
        server::send_response(&mut pipe, response).unwrap();
    }
    let mut pipe = Cursor::new(pipe);
    for response in &all {
        assert_eq!(&client::read_response(&mut pipe).unwrap(), response);
    }
    // El servicio ha colgado sin contestar.
    let error = client::read_response(&mut pipe).unwrap_err();
    assert!(matches!(error, IpcError::Closed), "{error:?}");
}

#[test]
fn los_avisos_van_y_vuelven() {
    let notices = [
        Notice::Block(Box::new(entry(7))),
        Notice::Update(Box::new(entry(7))),
        Notice::Many {
            blocks: vec![BlockBrief {
                id: BlockId(8),
                program: full_diagnosis().program,
            }],
            more: 12,
        },
    ];
    let mut pipe = Vec::new();
    for notice in &notices {
        server::send_notice(&mut pipe, notice).unwrap();
    }
    let mut pipe = Cursor::new(pipe);
    for notice in &notices {
        assert_eq!(&client::read_notice(&mut pipe).unwrap(), notice);
    }
}

/// El formato, a la vista: si cambia, hay que subir `PROTOCOL_VERSION`.
#[test]
fn el_formato_de_las_peticiones_es_fijo() {
    let bodies: Vec<String> = queries()
        .iter()
        .take(4)
        .map(|query| {
            let mut out = Vec::new();
            client::send_query(&mut out, query).unwrap();
            String::from_utf8(out.split_off(4)).unwrap()
        })
        .collect();
    assert_eq!(
        bodies,
        [
            r#"{"query":"status"}"#.to_owned(),
            r#"{"query":{"history":{"from":null,"limit":100}}}"#.to_owned(),
            r#"{"query":{"history":{"from":18446744073709551615,"limit":1}}}"#.to_owned(),
            format!(
                r#"{{"query":{{"explain":{{"program":{},"transport":"tcp","to":null}}}}}}"#,
                format_args!("\"{}\"", JAVA.replace('\\', r"\\"))
            ),
        ]
    );
}

#[test]
fn una_explicacion_se_pide_como_en_la_cli() {
    let mut request = ExplainRequest {
        program: java(),
        transport: Transport::Tcp,
        to: None,
    };
    assert_eq!(request.to_query(), Query::outbound_tcp(JAVA));

    request.transport = Transport::Udp;
    request.to = Some(Target {
        addr: addr("127.0.0.1"),
        port: Some(53),
    });
    assert_eq!(
        request.to_query(),
        Query {
            ip_protocol: Some(17),
            remote_addr: Some(addr("127.0.0.1")),
            remote_port: Some(53),
            loopback: Some(true),
            ..Query::outbound_tcp(JAVA)
        }
    );
}
