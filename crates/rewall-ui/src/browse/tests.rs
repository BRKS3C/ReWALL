//! Lo que enseña la ventana en cada caso (prompt 32): orden, búsqueda, páginas, servicio parado e
//! historial vacío.

use std::cell::RefCell;

use rewall_diag::{
    CategorySource, Diagnosis, FilterSummary, InstallState, OwnerCategory, OwnerName, OwnerStatus,
    Program, TextOptions, Verdict, render_text_with,
};
use rewall_ipc::{BlockEntry, BlockId, HistoryPage};
use rewall_model::{Guid, Key, Lang, UtcTime};

use super::*;
use crate::state::Down;

fn program(name: Option<&str>, exe: &str) -> Program {
    Program {
        nt_path: Some(format!(r"\device\harddiskvolume2\apps\{exe}")),
        path: Some(format!(r"C:\Apps\{exe}")),
        exe_name: Some(exe.to_owned()),
        name: name.map(str::to_owned),
        ..Program::default()
    }
}

fn diagnosis(name: Option<&str>, exe: &str) -> Diagnosis {
    Diagnosis {
        program: program(name, exe),
        verdict: Verdict::Blocked,
        connection: None,
        query: None,
        filter_id: Some(7),
        layer: None,
        filter: Some(FilterSummary {
            filter_id: 7,
            key: Key::from(Guid::from_u128(1)),
            name: "amwall default-catch-all".to_owned(),
            description: String::new(),
            action: "FWP_ACTION_BLOCK".to_owned(),
            callout_key: None,
            flags: String::new(),
            weight_range: 0,
            effective_weight: 0,
            persistent: true,
            boot_time: false,
            disabled: false,
            conditions: Vec::new(),
        }),
        sublayer: None,
        provider: None,
        strength: None,
        arbitration: None,
        owner: Some(OwnerStatus {
            name: OwnerName::Given("amwall".to_owned()),
            category: OwnerCategory::ThirdParty,
            kind: None,
            identified_by: CategorySource::Unknown,
            state: InstallState::NotInstalled,
            evidence: Vec::new(),
        }),
        others: None,
        simulation: Vec::new(),
        case: None,
        actions: Vec::new(),
        notes: Vec::new(),
    }
}

fn entry(id: u64, name: Option<&str>, exe: &str) -> BlockEntry {
    BlockEntry {
        id: BlockId(id),
        diagnosis: diagnosis(name, exe),
        count: 1,
        first_seen: UtcTime(id),
        last_seen: UtcTime(id),
        muted: false,
    }
}

fn history(entries: Vec<BlockEntry>) -> History {
    History {
        entries,
        ..History::default()
    }
}

fn three() -> History {
    history(vec![
        entry(3, Some("Java(TM) Platform SE binary"), "java.exe"),
        entry(2, Some("Brave Browser"), "brave.exe"),
        entry(1, None, "git.exe"),
    ])
}

fn when(time: UtcTime) -> String {
    format!("h{}", time.0)
}

fn screen(browser: &Browser, lang: Lang) -> Screen {
    browser.view(lang, &when)
}

fn loaded(history: History) -> Browser {
    let mut browser = Browser::new(None);
    browser.loaded(Ok(history));
    browser
}

fn ids(screen: &Screen) -> Vec<u64> {
    screen.rows.iter().map(|row| row.id.0).collect()
}

fn chosen(screen: &Screen) -> Option<u64> {
    screen.selected.map(|i| screen.rows[i].id.0)
}

#[test]
fn mientras_no_contesta_el_servicio_lo_dice_y_no_hay_lista() {
    let screen = screen(&Browser::new(None), Lang::Es);
    assert!(screen.rows.is_empty() && screen.detail.is_none());
    let placeholder = screen.placeholder.expect("dice algo");
    assert_eq!(placeholder.title, "Conectando con el servicio…");
}

#[test]
fn con_el_servicio_parado_lo_dice_y_no_parece_que_vaya_bien() {
    let mut browser = Browser::new(None);
    browser.loaded(Err(Down::Stopped));
    for (lang, title) in [
        (Lang::Es, "El servicio está parado"),
        (Lang::En, "The service is stopped"),
    ] {
        let screen = screen(&browser, lang);
        assert_eq!(screen.placeholder.expect("lo dice").title, title);
        assert_eq!(screen.subtitle, title);
        assert!(screen.rows.is_empty() && screen.detail.is_none());
    }
}

#[test]
fn si_se_pierde_el_servicio_queda_lo_ultimo_que_se_vio_y_se_avisa() {
    let mut browser = loaded(three());
    browser.loaded(Err(Down::Unresponsive));
    let screen = screen(&browser, Lang::Es);
    assert_eq!(ids(&screen), [3, 2, 1]);
    assert_eq!(screen.subtitle, "El servicio no responde");
    let notice = screen.notice.expect("avisa");
    assert!(notice.contains("lo último que se vio"), "{notice}");
    assert!(
        screen.detail.expect("se puede leer").mute.is_none(),
        "sin servicio no se silencia"
    );
}

#[test]
fn con_el_historial_vacio_lo_dice() {
    let screen = screen(&loaded(History::default()), Lang::En);
    assert_eq!(
        screen.placeholder.expect("lo dice").title,
        "No blocks recorded"
    );
    assert_eq!(screen.subtitle, "No blocked programs");
    assert!(screen.detail.is_none());
}

#[test]
fn la_lista_va_del_bloqueo_mas_nuevo_al_mas_viejo_y_elige_el_primero() {
    let screen = screen(
        &loaded(history(vec![
            entry(1, None, "git.exe"),
            entry(3, None, "java.exe"),
            entry(2, None, "brave.exe"),
        ])),
        Lang::Es,
    );
    assert_eq!(ids(&screen), [3, 2, 1]);
    assert_eq!(chosen(&screen), Some(3));
    assert_eq!(screen.subtitle, "3 programas bloqueados");
}

#[test]
fn cada_fila_dice_programa_ejecutable_hora_y_veces() {
    let mut again = entry(3, Some("Java(TM) Platform SE binary"), "java.exe");
    again.count = 12;
    again.muted = true;
    let screen = screen(
        &loaded(history(vec![again, entry(1, None, "git.exe")])),
        Lang::Es,
    );
    let row = &screen.rows[0];
    assert_eq!(row.title, "Java(TM) Platform SE binary");
    assert_eq!((row.exe.as_str(), row.when.as_str()), ("java.exe", "h3"));
    assert_eq!(row.count, "12 veces");
    assert!(row.muted);
    assert_eq!(
        row.accessible,
        "Java(TM) Platform SE binary, java.exe, h3, 12 veces, silenciado"
    );
    let row = &screen.rows[1];
    assert_eq!(
        (row.title.as_str(), row.count.as_str()),
        ("git.exe", "1 vez")
    );
    // Sin nombre, el ejecutable ya es el título: no se repite.
    assert_eq!(row.exe, "");
    assert_eq!(row.accessible, "git.exe, h1, 1 vez");
}

#[test]
fn dos_causas_del_mismo_programa_son_un_programa() {
    let screen = screen(
        &loaded(history(vec![
            entry(2, None, "java.exe"),
            entry(1, None, "java.exe"),
        ])),
        Lang::Es,
    );
    assert_eq!(screen.rows.len(), 2);
    assert_eq!(screen.subtitle, "1 programa bloqueado");
}

#[test]
fn el_bloqueo_del_aviso_sale_elegido() {
    let mut browser = Browser::new(Some(BlockId(2)));
    browser.loaded(Ok(three()));
    let screen = screen(&browser, Lang::Es);
    assert_eq!(chosen(&screen), Some(2));
    assert_eq!(screen.notice, None);
}

#[test]
fn si_el_bloqueo_pedido_ya_no_esta_se_dice_y_se_elige_el_primero() {
    let mut browser = Browser::new(Some(BlockId(9)));
    browser.loaded(Ok(three()));
    let screen = screen(&browser, Lang::Es);
    assert_eq!(chosen(&screen), Some(3));
    let notice = screen.notice.expect("lo dice");
    assert!(notice.contains("ya no está"), "{notice}");
    // Al elegir otro, el aviso ya no hace falta.
    browser.select(BlockId(1));
    assert_eq!(browser.view(Lang::Es, &when).notice, None);
}

#[test]
fn se_busca_por_programa_ejecutable_ruta_y_quien_bloquea() {
    let mut browser = loaded(three());
    for (search, found) in [
        ("BRAVE", vec![2]),
        ("java.exe", vec![3]),
        (r"c:\apps\git", vec![1]),
        ("amwall", vec![3, 2, 1]),
        ("amwall brave", vec![2]),
        ("  ", vec![3, 2, 1]),
    ] {
        browser.search(search);
        assert_eq!(ids(&screen(&browser, Lang::Es)), found, "{search}");
    }
}

#[test]
fn sin_resultados_se_dice_y_al_borrar_vuelve_lo_elegido() {
    let mut browser = loaded(three());
    browser.select(BlockId(2));
    browser.search("nada de nada");
    let empty = screen(&browser, Lang::Es);
    assert!(empty.rows.is_empty() && empty.detail.is_none());
    let placeholder = empty.placeholder.expect("lo dice");
    assert!(
        placeholder.title.contains("nada de nada"),
        "{}",
        placeholder.title
    );
    // Lo escrito sigue contando programas de todo el historial.
    assert_eq!(empty.subtitle, "3 programas bloqueados");
    browser.search("java");
    assert_eq!(chosen(&screen(&browser, Lang::Es)), Some(3));
    browser.search("");
    assert_eq!(chosen(&screen(&browser, Lang::Es)), Some(2));
}

#[test]
fn las_flechas_recorren_lo_que_se_ve_sin_salirse() {
    let mut browser = loaded(three());
    for (step, expected) in [(1, 2), (1, 1), (1, 1), (-1, 2), (-10, 3)] {
        browser.step(step);
        assert_eq!(
            chosen(&screen(&browser, Lang::Es)),
            Some(expected),
            "{step}"
        );
    }
}

#[test]
fn una_recarga_no_cambia_lo_elegido() {
    let mut browser = loaded(three());
    browser.select(BlockId(1));
    let mut newer = three();
    newer.entries.insert(0, entry(4, None, "curl.exe"));
    browser.loaded(Ok(newer));
    assert_eq!(chosen(&screen(&browser, Lang::Es)), Some(1));
}

#[test]
fn un_bloqueo_nuevo_no_cambia_el_que_se_esta_viendo() {
    // El botón de silenciar no lleva número: si un bloqueo que llega cambia lo que se ve, se puede silenciar
    // otro programa (F-30594b319b).
    let mut newer = three();
    newer.entries.insert(0, entry(4, None, "curl.exe"));
    // Sin haber elegido nada, con el pedido ausente y con lo elegido fuera de la búsqueda.
    let mut searched = loaded(three());
    searched.select(BlockId(1));
    searched.search("java");
    for mut browser in [loaded(three()), Browser::new(Some(BlockId(9))), searched] {
        browser.loaded(Ok(three()));
        let before = chosen(&screen(&browser, Lang::Es));
        assert_eq!(before, Some(3));
        browser.loaded(Ok(newer.clone()));
        browser.search("");
        let after = chosen(&screen(&browser, Lang::Es));
        assert_eq!(browser.mute_change().map(|(id, _)| id.0), after);
        assert!(after == Some(3) || after == Some(1), "{after:?}");
    }
    // El que se pidió y aún no había llegado, sí sale elegido al llegar.
    let mut browser = Browser::new(Some(BlockId(4)));
    browser.loaded(Ok(three()));
    browser.loaded(Ok(newer));
    assert_eq!(chosen(&screen(&browser, Lang::Es)), Some(4));
}

#[test]
fn pedir_otro_bloqueo_con_la_ventana_abierta_lo_elige_y_quita_la_busqueda() {
    let mut browser = loaded(three());
    browser.search("java");
    browser.open(Some(BlockId(1)));
    let screen = screen(&browser, Lang::Es);
    assert_eq!(chosen(&screen), Some(1));
    assert_eq!(browser.search_text(), "");
    // Sin número, se queda como está.
    browser.open(None);
    assert_eq!(chosen(&browser.view(Lang::Es, &when)), Some(1));
}

#[test]
fn la_explicacion_dice_lo_mismo_que_rewall_why() {
    let mut browser = loaded(three());
    for details in [false, true] {
        if details {
            browser.toggle_details();
        }
        for lang in [Lang::Es, Lang::En] {
            let detail = screen(&browser, lang).detail.expect("hay elegido");
            assert_eq!(detail.details_shown, details);
            let options = TextOptions {
                details,
                ..TextOptions::default()
            };
            let cli = render_text_with(
                &diagnosis(Some("Java(TM) Platform SE binary"), "java.exe"),
                lang,
                &options,
            );
            let squeeze = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
            let cli = squeeze(&cli);
            let explanation = &detail.explanation;
            let actions = explanation.actions.as_ref().expect("hay qué hacer");
            let parts = std::iter::once(&explanation.headline)
                .chain(
                    explanation
                        .rows
                        .iter()
                        .flat_map(|(label, values)| std::iter::once(label).chain(values)),
                )
                .chain(&actions.items)
                .chain(&explanation.notes)
                .chain(&explanation.details);
            // En el mismo orden que en la consola.
            let mut from = 0;
            for part in parts {
                let part = squeeze(part);
                let at = cli[from..].find(&part);
                from += at.unwrap_or_else(|| panic!("falta «{part}» en: {cli}")) + part.len();
            }
            assert_eq!(explanation.details.is_some(), details);
        }
    }
}

#[test]
fn se_silencia_o_se_deja_de_silenciar_el_elegido() {
    let mut muted = entry(2, Some("Brave Browser"), "brave.exe");
    muted.muted = true;
    let mut nameless = entry(1, None, "x.exe");
    nameless.diagnosis.program.nt_path = None;
    let mut browser = loaded(history(vec![entry(3, None, "java.exe"), muted, nameless]));
    let button = screen(&browser, Lang::Es)
        .detail
        .and_then(|d| d.mute)
        .expect("se puede");
    assert_eq!(button, "Silenciar este programa");
    assert_eq!(browser.mute_change(), Some((BlockId(3), true)));
    browser.select(BlockId(2));
    let button = screen(&browser, Lang::En)
        .detail
        .and_then(|d| d.mute)
        .expect("se puede");
    assert_eq!(button, "Unmute this program");
    assert_eq!(browser.mute_change(), Some((BlockId(2), false)));
    // Sin ruta no hay a quién silenciar.
    browser.select(BlockId(1));
    assert!(
        screen(&browser, Lang::Es)
            .detail
            .expect("se explica")
            .mute
            .is_none()
    );
    assert_eq!(browser.mute_change(), None);
}

#[test]
fn si_silenciar_falla_se_dice_hasta_la_siguiente_accion() {
    let mut browser = loaded(three());
    browser.mute_failed();
    let notice = screen(&browser, Lang::Es).notice.expect("lo dice");
    assert!(notice.contains("No se pudo"), "{notice}");
    browser.select(BlockId(2));
    assert_eq!(screen(&browser, Lang::Es).notice, None);
}

#[test]
fn los_textos_de_fuera_no_traen_controles_a_la_ventana() {
    let mut bad = entry(1, Some("Mal\u{202E}o\nPrograma"), "x.exe");
    bad.diagnosis.program.exe_name = Some("x\r\n.exe".to_owned());
    let screen = screen(&loaded(history(vec![bad])), Lang::Es);
    let row = &screen.rows[0];
    for text in [&row.title, &row.exe, &row.accessible] {
        assert!(
            !text.chars().any(|c| c.is_control() || c == '\u{202E}'),
            "{text:?}"
        );
    }
}

#[test]
fn se_dice_lo_que_no_cabe() {
    let mut partial = three();
    partial.skipped = 2;
    let notice = screen(&loaded(partial), Lang::Es).notice.expect("lo dice");
    assert!(notice.contains('2'), "{notice}");
    let mut long = three();
    long.truncated = true;
    let notice = screen(&loaded(long), Lang::En).notice.expect("lo dice");
    assert!(notice.contains("most recent"), "{notice}");
}

/// Las páginas del servicio, por su número de `from`.
fn pages(
    pages: &RefCell<Vec<(Option<u64>, HistoryPage)>>,
) -> impl FnMut(Option<BlockId>) -> Result<HistoryPage, Down> {
    move |from| {
        let (expected, page) = pages.borrow_mut().remove(0);
        assert_eq!(from.map(|id| id.0), expected);
        Ok(page)
    }
}

fn page(ids: &[u64], next: Option<u64>, skipped: u32) -> HistoryPage {
    HistoryPage {
        entries: ids.iter().map(|&id| entry(id, None, "a.exe")).collect(),
        next: next.map(BlockId),
        skipped,
    }
}

#[test]
fn se_leen_todas_las_paginas() {
    let served = RefCell::new(vec![
        (None, page(&[5, 4], Some(3), 1)),
        (Some(3), page(&[3], Some(1), 2)),
        (Some(1), page(&[1], None, 0)),
    ]);
    let history = collect(pages(&served)).expect("se leen");
    assert_eq!(
        history.entries.iter().map(|e| e.id.0).collect::<Vec<_>>(),
        [5, 4, 3, 1]
    );
    assert_eq!((history.skipped, history.truncated), (3, false));
}

#[test]
fn una_pagina_que_no_avanza_no_se_repite_sin_fin() {
    let served = RefCell::new(vec![
        (None, page(&[5], Some(3), 0)),
        (Some(3), page(&[3], Some(3), 0)),
    ]);
    let history = collect(pages(&served)).expect("acaba");
    assert_eq!(history.entries.len(), 2);
}

#[test]
fn el_historial_tiene_un_tope() {
    let mut next = u64::MAX;
    let history = collect(|_| {
        next -= 100;
        let ids: Vec<u64> = (0..100).map(|i| next + 99 - i).collect();
        Ok(page(&ids, Some(next - 1), 0))
    })
    .expect("acaba");
    assert_eq!(history.entries.len(), MAX_ENTRIES);
    assert!(history.truncated);
}

#[test]
fn si_el_servicio_se_va_a_media_lectura_no_se_da_por_bueno() {
    let mut asked = 0;
    let result = collect(|_| {
        asked += 1;
        if asked == 1 {
            Ok(page(&[5], Some(3), 0))
        } else {
            Err(Down::Stopped)
        }
    });
    assert_eq!(result.map(|h| h.entries.len()), Err(Down::Stopped));
}

#[test]
fn entre_dos_lecturas_del_historial_pasa_un_rato() {
    use std::time::Duration;

    assert_eq!(pause(Duration::ZERO), BETWEEN_READS);
    assert_eq!(pause(BETWEEN_READS / 4), BETWEEN_READS * 3 / 4);
    assert_eq!(pause(BETWEEN_READS), Duration::ZERO);
    assert_eq!(pause(Duration::from_secs(3600)), Duration::ZERO);
    assert!(BETWEEN_READS >= Duration::from_secs(2));
}
