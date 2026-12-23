//! La conexión de verdad (`rewall_ui::live`) contra un servicio falso al otro lado de un named pipe de verdad.

// Un test: si algo no es lo que se espera, que falle.
#![allow(clippy::expect_used)]

use std::thread;
use std::time::Duration;

use rewall_diag::{Diagnosis, Program, Verdict};
use rewall_ipc::server::{handshake, read_request, send_notice, send_response};
use rewall_ipc::{
    BlockEntry, BlockId, ChangeRequest, HistoryPage, Notice, PageLimit, ProgramPath, QueryRequest,
    Refusal, Request, Response, VerifiedClient,
};
use rewall_model::UtcTime;
use rewall_sys::pipe::{Endpoint, PipeServer, TestServer};
use rewall_ui::link::{Notices as _, Service as _};
use rewall_ui::live::{MuteFailed, Pipe};
use rewall_ui::state::Down;

const LIMIT: Duration = Duration::from_secs(10);

fn endpoint(tag: &str) -> Endpoint {
    let id = std::process::id();
    Endpoint::for_tests(
        &format!("ReWALL-test-ui-{tag}-{id}"),
        TestServer::ThisUser(id),
    )
}

/// Atiende una conexión: contesta `response` a lo primero que le pregunten y, si hay `notices`, los manda.
fn fake_service(
    endpoint: &Endpoint,
    response: Response,
    notices: Vec<Notice>,
) -> thread::JoinHandle<QueryRequest> {
    let mut server = PipeServer::for_tests(endpoint, 1, 1).expect("se crea el pipe");
    thread::spawn(move || {
        let mut connection = server.accept().expect("conecta").expect("sin parar");
        handshake(&mut connection.within(LIMIT)).expect("saluda");
        let request = read_request(&mut connection.within(LIMIT))
            .expect("pregunta")
            .expect("algo");
        let Request::Query(query) = request else {
            panic!("un cambio: {request:?}");
        };
        send_response(&mut connection.within(LIMIT), &response).expect("contesta");
        for notice in notices {
            send_notice(&mut connection.within(LIMIT), &notice).expect("avisa");
        }
        // El cliente que espera avisos no cierra: no hace falta esperarle.
        connection.finish(Duration::from_secs(1));
        query
    })
}

#[test]
fn se_suscribe_recibe_los_avisos_y_nota_que_el_servicio_se_va() {
    let endpoint = endpoint("avisos");
    let notice = Notice::Many {
        blocks: Vec::new(),
        more: 3,
    };
    let service = fake_service(&endpoint, Response::Subscribed, vec![notice.clone()]);
    let mut notices = Pipe::new(endpoint).subscribe().expect("se suscribe");
    assert_eq!(notices.next(), Ok(notice));
    assert_eq!(notices.next(), Err(Down::Stopped));
    assert_eq!(service.join().expect("acaba"), QueryRequest::Subscribe);
}

#[test]
fn comprueba_con_una_pagina_de_un_bloqueo_y_ocupado_es_que_contesta() {
    let busy = Response::Refused(Refusal::Busy);
    for response in [Response::History(Default::default()), busy] {
        let endpoint = endpoint("comprobar");
        let service = fake_service(&endpoint, response, Vec::new());
        assert_eq!(Pipe::new(endpoint).ping(), Ok(()));
        let asked = service.join().expect("acaba");
        assert!(
            matches!(asked, QueryRequest::History { from: None, limit } if limit.get() == 1),
            "{asked:?}"
        );
    }
}

#[test]
fn una_respuesta_que_no_toca_es_que_no_responde() {
    let endpoint = endpoint("rara");
    let service = fake_service(&endpoint, Response::Done, Vec::new());
    assert!(matches!(
        Pipe::new(endpoint).subscribe(),
        Err(Down::Unresponsive)
    ));
    service.join().expect("acaba");
}

#[test]
fn sin_pipe_el_servicio_esta_parado() {
    let pipe = Pipe::new(endpoint("no-hay"));
    assert!(matches!(pipe.subscribe(), Err(Down::Stopped)));
    assert_eq!(pipe.ping(), Err(Down::Stopped));
}

/// Solo en el test: el servicio de verdad exige que el cliente sea la interfaz instalada (R30).
struct TestUi;
impl VerifiedClient for TestUi {}

const PROGRAM: &str = r"\device\harddiskvolume2\a\b.exe";

fn entry(id: u64, nt_path: Option<&str>) -> BlockEntry {
    BlockEntry {
        id: BlockId(id),
        diagnosis: Diagnosis {
            program: Program {
                nt_path: nt_path.map(str::to_owned),
                ..Program::default()
            },
            verdict: Verdict::Blocked,
            connection: None,
            query: None,
            filter_id: None,
            layer: None,
            filter: None,
            sublayer: None,
            provider: None,
            strength: None,
            arbitration: None,
            owner: None,
            others: None,
            simulation: Vec::new(),
            case: None,
            actions: Vec::new(),
            notes: Vec::new(),
        },
        count: 1,
        first_seen: UtcTime(0),
        last_seen: UtcTime(0),
        muted: false,
    }
}

/// Un servicio que enseña `page` y, si le piden un cambio, contesta `answer`. Devuelve el cambio.
fn muting_service(
    endpoint: &Endpoint,
    page: Vec<BlockEntry>,
    answer: Response,
) -> thread::JoinHandle<Option<ChangeRequest>> {
    let mut server = PipeServer::for_tests(endpoint, 1, 1).expect("se crea el pipe");
    thread::spawn(move || {
        let mut connection = server.accept().expect("conecta").expect("sin parar");
        handshake(&mut connection.within(LIMIT)).expect("saluda");
        let request = read_request(&mut connection.within(LIMIT)).expect("pregunta");
        assert!(matches!(
            request,
            Some(Request::Query(QueryRequest::History { .. }))
        ));
        let page = HistoryPage {
            entries: page,
            ..HistoryPage::default()
        };
        send_response(&mut connection.within(LIMIT), &Response::History(page)).expect("contesta");
        // Si no hay nada que pedir, cierra.
        let change = match read_request(&mut connection.within(LIMIT)) {
            Ok(Some(Request::Change(change))) => change.authorize(&TestUi),
            _ => return None,
        };
        send_response(&mut connection.within(LIMIT), &answer).expect("contesta");
        connection.finish(Duration::from_secs(1));
        Some(change)
    })
}

#[test]
fn silenciar_pide_el_programa_del_bloqueo_que_se_pulso() {
    for (answer, result) in [
        (Response::Done, Ok(())),
        (Response::Refused(Refusal::Busy), Err(MuteFailed)),
    ] {
        let endpoint = endpoint("silenciar");
        let service = muting_service(&endpoint, vec![entry(7, Some(PROGRAM))], answer);
        assert_eq!(Pipe::new(endpoint).mute(BlockId(7)), result);
        let program = ProgramPath::new(PROGRAM).expect("vale");
        assert_eq!(
            service.join().expect("acaba"),
            Some(ChangeRequest::Mute { program })
        );
    }
}

#[test]
fn dejar_de_silenciar_pide_lo_contrario() {
    let endpoint = endpoint("volver");
    let service = muting_service(&endpoint, vec![entry(7, Some(PROGRAM))], Response::Done);
    assert_eq!(Pipe::new(endpoint).set_muted(BlockId(7), false), Ok(()));
    let program = ProgramPath::new(PROGRAM).expect("vale");
    assert_eq!(
        service.join().expect("acaba"),
        Some(ChangeRequest::Unmute { program })
    );
}

#[test]
fn lee_el_historial_para_la_ventana() {
    let endpoint = endpoint("historial");
    let page = HistoryPage {
        entries: vec![entry(2, Some(PROGRAM))],
        ..HistoryPage::default()
    };
    let service = fake_service(&endpoint, Response::History(page), Vec::new());
    let history = Pipe::new(endpoint).history().expect("se lee");
    assert_eq!(history.entries, [entry(2, Some(PROGRAM))]);
    let asked = service.join().expect("acaba");
    assert!(
        matches!(asked, QueryRequest::History { from: None, limit } if limit == PageLimit::MAX),
        "{asked:?}"
    );
}

/// Cualquiera puede provocar avisos seguidos, y leer el historial gasta el presupuesto del usuario: que
/// el servicio diga que está ocupado no es que no conteste.
#[test]
fn si_el_servicio_esta_ocupado_se_vuelve_a_pedir_la_pagina() {
    let endpoint = endpoint("ocupado");
    let mut server = PipeServer::for_tests(&endpoint, 4, 4).expect("se crea el pipe");
    let service = thread::spawn(move || {
        let page = HistoryPage {
            entries: vec![entry(2, Some(PROGRAM))],
            ..HistoryPage::default()
        };
        let answers = [
            Response::Refused(Refusal::Busy),
            Response::Refused(Refusal::Busy),
            Response::History(page),
        ];
        for answer in answers {
            let mut connection = server.accept().expect("conecta").expect("sin parar");
            handshake(&mut connection.within(LIMIT)).expect("saluda");
            read_request(&mut connection.within(LIMIT)).expect("pregunta");
            send_response(&mut connection.within(LIMIT), &answer).expect("contesta");
            connection.finish(Duration::from_secs(1));
        }
    });
    let history = Pipe::new(endpoint).history().expect("se lee al final");
    assert_eq!(history.entries.len(), 1);
    service.join().expect("acaba");
}

/// El bloqueo ya no está (sale el siguiente), no hay ruta o no hay nada: no se pide ningún cambio.
#[test]
fn sin_ese_bloqueo_no_se_silencia_otro() {
    for page in [
        vec![entry(6, Some(PROGRAM))],
        vec![entry(7, None)],
        Vec::new(),
    ] {
        let endpoint = endpoint("nada");
        let service = muting_service(&endpoint, page, Response::Done);
        assert_eq!(Pipe::new(endpoint).mute(BlockId(7)), Err(MuteFailed));
        assert_eq!(service.join().expect("acaba"), None);
    }
}
