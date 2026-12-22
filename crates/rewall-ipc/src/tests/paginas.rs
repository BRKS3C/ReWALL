//! Las páginas del historial: siempre caben en un mensaje, sin perder entradas por el camino.

use super::*;
use crate::{HistoryPage, MAX_TEXT_BYTES, PageLimit, Response, client, server};

fn ids(page: &HistoryPage) -> Vec<u64> {
    page.entries.iter().map(|e| e.id.0).collect()
}

fn travels(page: HistoryPage) {
    let sent = Response::History(page);
    let mut pipe = Vec::new();
    server::send_response(&mut pipe, &sent).unwrap();
    assert_eq!(client::read_response(&mut Cursor::new(pipe)).unwrap(), sent);
}

/// Una entrada tan grande como la puede hacer un programa con una ruta larguísima.
fn huge(id: u64) -> BlockEntry {
    let mut entry = entry(id);
    let text = "\u{ffff}".repeat(MAX_TEXT_BYTES / 3);
    entry.diagnosis.program.nt_path = Some(text.clone());
    entry.diagnosis.program.path = Some(text.clone());
    entry.diagnosis.program.name = Some(text.clone());
    entry.diagnosis.query = Some(Query::outbound_tcp(text));
    entry
}

/// Una entrada que no cabe en ningún mensaje.
fn impossible(id: u64) -> BlockEntry {
    let mut entry = entry(id);
    entry.diagnosis.provider.as_mut().unwrap().description = "x".repeat(MAX_TEXT_BYTES + 1);
    entry
}

#[test]
fn una_pagina_lleva_las_que_se_piden_y_dice_por_donde_seguir() {
    let limit = PageLimit::new(2).unwrap();
    let page = HistoryPage::fill(limit, [9, 7, 5, 3].map(entry));
    assert_eq!(ids(&page), [9, 7]);
    assert_eq!((page.next, page.skipped), (Some(BlockId(5)), 0));
    travels(page);

    let page = HistoryPage::fill(limit, [5, 3].map(entry));
    assert_eq!(ids(&page), [5, 3]);
    assert_eq!(page.next, None);

    assert_eq!(HistoryPage::fill(limit, []), HistoryPage::default());
}

/// Con entradas enormes, la página sale con menos, y las demás, en las siguientes: un programa con
/// una ruta larguísima no puede esconder los bloqueos de los demás.
#[test]
fn si_no_caben_todas_siguen_en_otra_pagina() {
    let all: Vec<BlockEntry> = (1..=20)
        .rev()
        .map(|id| if id % 5 == 0 { entry(id) } else { huge(id) })
        .collect();
    let mut seen = Vec::new();
    let mut from = Some(BlockId(20));
    let mut pages = 0;
    while let Some(start) = from {
        let rest = all.iter().filter(|e| e.id <= start).cloned();
        let page = HistoryPage::fill(PageLimit::MAX, rest);
        assert!(!page.entries.is_empty());
        assert_eq!(page.skipped, 0);
        seen.extend(ids(&page));
        from = page.next;
        pages += 1;
        travels(page);
    }
    assert_eq!(seen, (1..=20).rev().collect::<Vec<_>>());
    assert!(pages > 1);
}

/// Una que no cabe ni sola no corta la lista: se salta y se cuenta, para poder decirlo.
#[test]
fn la_que_no_cabe_ni_sola_se_cuenta() {
    let entries = [impossible(4), entry(3), impossible(2), entry(1)];
    let page = HistoryPage::fill(PageLimit::MAX, entries);
    assert_eq!(ids(&page), [3, 1]);
    assert_eq!((page.next, page.skipped), (None, 2));
    travels(page);
}
