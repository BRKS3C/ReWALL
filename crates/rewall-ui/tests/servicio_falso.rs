//! La conexión de verdad (`rewall_ui::live`) contra un servicio falso al otro lado de un named pipe de verdad.

// Un test: si algo no es lo que se espera, que falle.
#![allow(clippy::expect_used)]

use std::thread;
use std::time::Duration;

use rewall_ipc::server::{handshake, read_request, send_notice, send_response};
use rewall_ipc::{Notice, QueryRequest, Refusal, Request, Response};
use rewall_sys::pipe::{Endpoint, PipeServer, TestServer};
use rewall_ui::link::{Notices as _, Service as _};
use rewall_ui::live::Pipe;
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
