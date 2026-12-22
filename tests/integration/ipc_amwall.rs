//! `rewall-ipc` con el caso real: lo que el servicio explicaría sobre el fixture del 2026-12-18
//! llega igual al cliente, y con mucho margen hasta los topes del protocolo.

use std::io::Cursor;

use rewall_diag::{
    Diagnosis, EventCollection, StateSource, explain_event, explain_program, render_text,
    status_report,
};
use rewall_ipc::{
    BlockEntry, BlockId, ExplainRequest, HistoryPage, MAX_RESPONSE_BYTES, PageLimit, ProgramPath,
    Response, Transport, client, server,
};
use rewall_model::{Direction, Lang, UtcTime, wellknown};

use crate::diag_amwall::{AfterUninstall, JAVA_NT, SNAP, event};

/// Lo manda como el servicio, lo lee como el cliente y devuelve los bytes que ha ocupado.
fn travel(response: &Response) -> usize {
    let mut pipe = Vec::new();
    server::send_response(&mut pipe, response).expect("cabe");
    let read = client::read_response(&mut Cursor::new(&pipe)).expect("se lee");
    assert_eq!(&read, response);
    pipe.len()
}

fn entry(id: u64, diagnosis: Diagnosis) -> BlockEntry {
    BlockEntry {
        id: BlockId(id),
        diagnosis,
        count: 1,
        first_seen: UtcTime(1),
        last_seen: UtcTime(1),
        muted: false,
    }
}

/// Un descarte de cada filtro del fixture, con todas las clases de condiciones que tiene un PC de
/// verdad, leído por páginas.
#[test]
fn la_explicacion_de_cada_filtro_real_llega_igual() {
    let mut drop = event(
        0,
        wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Direction::Outbound,
    );
    let mut all: Vec<BlockEntry> = Vec::new();
    for filter in SNAP.filters() {
        let Some(layer) = SNAP.layer(&filter.layer_key) else {
            continue;
        };
        if let rewall_model::NetEventKind::ClassifyDrop {
            filter_id,
            layer_id,
            ..
        } = &mut drop.kind
        {
            *filter_id = filter.filter_id;
            *layer_id = layer.layer_id;
        }
        let id = all.len() as u64;
        all.push(entry(id, explain_event(&SNAP, &drop, &AfterUninstall)));
    }
    assert!(all.len() > 500, "{}", all.len());

    let mut read = 0;
    while read < all.len() {
        let page = HistoryPage::fill(PageLimit::MAX, all[read..].iter().cloned());
        assert_eq!(page.skipped, 0);
        // Cien bloqueos de verdad caben en una página.
        assert_eq!(page.entries.len(), (all.len() - read).min(100));
        read += page.entries.len();
        travel(&Response::History(page));
    }
}

#[test]
fn explicar_java_por_el_pipe_dice_lo_mismo() {
    let request = ExplainRequest {
        program: ProgramPath::new(JAVA_NT).expect("es una ruta"),
        transport: Transport::Tcp,
        to: None,
    };
    let diagnosis = explain_program(&SNAP, &request.to_query(), &AfterUninstall);
    let sent = Response::Explanation(Box::new(diagnosis.clone()));
    let mut pipe = Vec::new();
    server::send_response(&mut pipe, &sent).expect("cabe");
    let Response::Explanation(read) =
        client::read_response(&mut Cursor::new(&pipe)).expect("se lee")
    else {
        panic!("no es una explicación");
    };
    for lang in Lang::ALL {
        assert_eq!(render_text(&read, lang), render_text(&diagnosis, lang));
    }
}

#[test]
fn el_estado_real_llega_igual_y_con_margen() {
    let mut report = status_report(&SNAP, &AfterUninstall, StateSource::Live);
    report.events = Some(EventCollection::On { keywords: vec![] });
    let bytes = travel(&Response::Status(Box::new(report)));
    assert!(bytes < MAX_RESPONSE_BYTES / 10, "{bytes}");
}
