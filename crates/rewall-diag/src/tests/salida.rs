//! Tests de lo que se imprime (prompt 13): los textos de fuera salen limpios (revisión de
//! seguridad del prompt 11, `THREAT-MODEL.md`: los nombres de la API en vivo pueden traer ESC y
//! cambios de dirección), la sección "Detalles", la orden que la enseña y el informe de
//! `rewall status` (R10: huérfanos destacados, pesos y empates). Lo que esperan sale del prompt
//! 13 y de `PLANS.md`, no del código.

use super::*;
use crate::{
    DiagnosisJson, EventCollection, HistoryProblem, HistoryStatus, StateSource, StatusReport,
    TextOptions, render_status_json, render_status_text, render_text_with, status_report,
};
use rewall_model::FolderProblem;

/// Un nombre que intenta colorear la consola de rojo (ESC [ 31 m) y darle la vuelta al texto
/// (U+202E), y una descripción que intenta empezar una línea que parezca de ReWALL.
const EVIL: &str = "Evil\u{1b}[31mWall\u{202E}exe.gpj";
const EVIL_LINE: &str = "nada\n  Lo bloquea    el Firewall de Windows";

/// El caso D con nombres hostiles en el proveedor, la subcapa y el filtro.
fn hostile_snapshot() -> WfpSnapshot {
    let mut provider = provider(OTHER_PROVIDER, EVIL, None);
    provider.description = EVIL_LINE.into();
    let mut block = filter(600, EVIL, ActionType::Block, OTHER_SUBLAYER, None);
    block.description = EVIL_LINE.into();
    snapshot(
        vec![provider],
        vec![sublayer(OTHER_SUBLAYER, EVIL, 0xFFFE, Some(OTHER_PROVIDER))],
        vec![block],
    )
}

fn assert_clean(text: &str) {
    assert!(!text.contains('\u{1b}'), "lleva ESC:\n{text}");
    assert!(!text.contains('\u{202E}'), "lleva U+202E:\n{text}");
    for line in text.lines() {
        assert!(
            !line.trim_start().starts_with("Lo bloquea    el Firewall"),
            "una descripción empezó una línea:\n{text}"
        );
    }
}

#[test]
fn los_nombres_con_escapes_y_cambios_de_direccion_salen_limpios() {
    let snap = hostile_snapshot();
    let d = explain_event(&snap, &drop_event(600), &FakeProbe::with_files(&[JAVA_DOS]));
    // Sin pruebas de que su dueño se desinstalara, es un ajeno del que no se sabe; aquí solo
    // importa que el filtro y su proveedor salen en el texto.
    assert!(d.filter.is_some() && d.provider.is_some());

    let text = render_text(&d, Lang::Es);
    assert_clean(&text);
    // El nombre se sigue leyendo, sin el ESC ni el cambio de dirección.
    assert!(text.contains("Evil [31mWallexe.gpj"), "{text}");

    let details = render_text_with(
        &d,
        Lang::Es,
        &TextOptions {
            details: true,
            details_command: Some("rewall why x\u{1b}[2J --details".into()),
            ..TextOptions::default()
        },
    );
    assert_clean(&details);
    assert!(details.contains("Detalles"), "{details}");

    let with_command = render_text_with(
        &d,
        Lang::Es,
        &TextOptions {
            details: false,
            details_command: Some("rewall why x\u{1b}[2J\u{202E} --details".into()),
            ..TextOptions::default()
        },
    );
    assert_clean(&with_command);

    // El JSON se lee igual, pero no lleva los caracteres tal cual.
    let json = render_json(&d, Lang::Es).unwrap();
    assert!(
        !json.contains('\u{1b}') && !json.contains('\u{202E}'),
        "{json}"
    );
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        value,
        serde_json::to_value(DiagnosisJson::new(&d, Lang::Es)).unwrap()
    );
    assert_eq!(value["filter"]["name"], EVIL);
    // El que viaja por el pipe lleva el nombre entero: lo limpia quien lo enseña.
    let back = round_trip(&d);
    assert_eq!(back, d);
    assert_eq!(back.filter.as_ref().unwrap().name, EVIL);
}

#[test]
fn status_tambien_limpia_los_nombres() {
    let snap = hostile_snapshot();
    let report = status_report(&snap, &FakeProbe::default(), StateSource::Live);
    let text = render_status_text(&report, Lang::Es);
    assert_clean(&text);
    let json = render_status_json(&report, Lang::Es).unwrap();
    assert!(
        !json.contains('\u{1b}') && !json.contains('\u{202E}'),
        "{json}"
    );
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(value["providers"][0]["name"], EVIL);
    let data = serde_json::to_string(&report).unwrap();
    let back: crate::StatusReport = serde_json::from_str(&data).unwrap();
    assert_eq!(back, report);
}

#[test]
fn los_detalles_dan_identificadores_claves_pesos_y_pruebas() {
    let snap = orphan_snapshot();
    let d = explain_event(&snap, &drop_event(600), &FakeProbe::with_files(&[JAVA_DOS]));
    let text = render_text_with(
        &d,
        Lang::Es,
        &TextOptions {
            details: true,
            details_command: Some("rewall why java --details".into()),
            ..TextOptions::default()
        },
    );
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.contains("Detalles"), "{text}");
    assert!(flat.contains("id 600"), "{text}");
    assert!(flat.contains(&OTHER_SUBLAYER.to_string()), "{text}");
    assert!(flat.contains("peso 0xFFFE"), "{text}");
    assert!(flat.contains("no tiene servicio"), "{text}");
    // Con los detalles ya en el texto, no se ofrece la orden que los enseña.
    assert!(!flat.contains("Ver los detalles"), "{text}");
    for line in text.lines() {
        assert!(
            line.chars().count() <= 76 || !line.trim().contains(' '),
            "línea demasiado larga: {line:?}"
        );
    }
}

#[test]
fn la_orden_de_los_detalles_es_lo_ultimo_que_se_puede_hacer() {
    let snap = orphan_snapshot();
    let d = explain_event(&snap, &drop_event(600), &FakeProbe::with_files(&[JAVA_DOS]));
    assert!(!d.actions.is_empty());
    let text = render_text_with(
        &d,
        Lang::Es,
        &TextOptions {
            details: false,
            details_command: Some("rewall why java --details".into()),
            ..TextOptions::default()
        },
    );
    let expected = format!(
        "{}. Ver los detalles: rewall why java --details",
        d.actions.len() + 1
    );
    assert!(text.contains(&expected), "{text}");
    // Sin opciones, el texto es el de siempre.
    assert_eq!(
        render_text_with(&d, Lang::Es, &TextOptions::default()),
        render_text(&d, Lang::Es)
    );
}

#[test]
fn status_destaca_los_huerfanos_los_pesos_y_los_empates() {
    // ViejoWall (huérfano, 0xFFFE) y una VPN instalada cuya subcapa empata con la del Firewall
    // de Windows (peso 2).
    let mut snap = orphan_snapshot().into_parts();
    let vpn = Guid::from_u128(0x0d1a6000_0000_4000_8000_0000000000a1);
    let vpn_sublayer = Guid::from_u128(0x0d1a6000_0000_4000_8000_0000000000a2);
    snap.providers
        .push(provider(vpn, "NordVPN", Some("nordvpn-service")));
    snap.sublayers
        .push(sublayer(vpn_sublayer, "NordVPN sublayer", 2, Some(vpn)));
    let snap = WfpSnapshot::new(snap);
    let probe = FakeProbe::with_files(&[JAVA_DOS]).with_service("nordvpn-service", true);
    let report = status_report(
        &snap,
        &probe,
        StateSource::Copy {
            file: "state.xml".into(),
        },
    );

    let viejo = report
        .providers
        .iter()
        .find(|p| p.name == "ViejoWall")
        .unwrap();
    assert!(viejo.orphan);
    assert_eq!(viejo.filters, 3);
    assert_eq!(viejo.top_weight, Some(0xFFFE));
    let nord = report
        .providers
        .iter()
        .find(|p| p.name == "NordVPN")
        .unwrap();
    assert!(!nord.orphan);
    assert_eq!(nord.owner.state, InstallState::Installed);

    // Las subcapas, de más a menos peso, y la de ViejoWall por encima de las de Windows.
    let weights: Vec<u16> = report.sublayers.iter().map(|s| s.weight).collect();
    let mut sorted = weights.clone();
    sorted.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(weights, sorted);
    assert!(report.sublayers[0].above_windows && report.sublayers[0].orphan);
    assert_eq!(report.top_windows_weight, Some(2));

    assert_eq!(report.ties.len(), 1);
    assert_eq!(report.ties[0].weight, 2);
    assert_eq!(report.ties[0].sublayers.len(), 2);

    let text = render_status_text(&report, Lang::Es);
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat.contains("Hay 1 proveedor huérfano"), "{text}");
    assert!(flat.contains("ViejoWall (programa): 3 filtros"), "{text}");
    assert!(
        flat.contains("por encima de todas las de Windows"),
        "{text}"
    );
    assert!(flat.contains("Empates de peso"), "{text}");
    assert!(flat.contains("«NordVPN sublayer»"), "{text}");
    assert!(flat.contains("programa de VPN: instalado"), "{text}");
    assert!(flat.contains("No se comprueba en una copia"), "{text}");
    assert!(flat.contains("se ha comprobado en este PC"), "{text}");
    for line in text.lines() {
        assert!(
            line.chars().count() <= 76,
            "línea demasiado larga: {line:?}"
        );
    }
}

#[test]
fn status_dice_si_la_recogida_de_eventos_esta_apagada() {
    let mut report = status_report(&orphan_snapshot(), &FakeProbe::default(), StateSource::Live);
    report.events = Some(EventCollection::Off);
    let text = render_status_text(&report, Lang::Es);
    assert!(text.contains("APAGADA"), "{text}");
    assert!(
        text.contains("netsh wfp set options netevents=on"),
        "{text}"
    );
    report.events = Some(EventCollection::On {
        keywords: Vec::new(),
    });
    assert!(render_status_text(&report, Lang::Es).contains("Activa"));
    // En vivo no hay nota de copia.
    assert!(!render_status_text(&report, Lang::Es).contains("Notas"));
}

/// Revisión de seguridad del prompt 13 (hallazgo 1): `status` no hace consultas sin límite por
/// muchos proveedores que haya (W5). "Programas instalados" se lee una vez, y solo un número
/// fijo de dueños se comprueba con consultas al sistema: los demás quedan "no se sabe" (nunca
/// "no instalado", que llevaría a ofrecer borrarlos) y el informe dice cuántos son.
#[test]
fn status_no_hace_consultas_sin_limite_con_muchos_proveedores() {
    const MANY: usize = 2000;
    let mut parts = orphan_snapshot().into_parts();
    for i in 0..MANY {
        let key = Guid::from_u128(0x0e00_0000_0000_4000_8000_0000_0000_0000 | i as u128);
        parts.providers.push(provider(
            key,
            &format!("Relleno{i}"),
            Some(&format!("relleno{i}")),
        ));
    }
    let snap = WfpSnapshot::new(parts);
    let probe = FakeProbe::with_files(&[JAVA_DOS]);
    let report = status_report(&snap, &probe, StateSource::Live);

    assert!(
        probe.uninstall_reads.get() <= 1,
        "«Programas instalados» se leyó {} veces",
        probe.uninstall_reads.get()
    );
    assert!(
        report.unchecked_owners > 0,
        "con {MANY} proveedores hay tope"
    );
    assert!(report.unchecked_owners < MANY + 2);
    // El que tiene filtros (ViejoWall) va primero y se comprueba: sigue siendo huérfano.
    let viejo = report
        .providers
        .iter()
        .find(|p| p.name == "ViejoWall")
        .unwrap();
    assert!(viejo.orphan, "{:?}", viejo.owner);
    // Los que no se comprobaron lo dicen en sus pruebas y nunca salen «no instalado».
    let not_checked: Vec<_> = report
        .providers
        .iter()
        .filter(|p| {
            p.owner.evidence.iter().any(|e| {
                matches!(e, Evidence::ServiceUnchecked { error, .. } if error.text(Lang::Es).contains("demasiados"))
            })
        })
        .collect();
    assert_eq!(not_checked.len(), report.unchecked_owners);
    for p in not_checked {
        assert_ne!(
            p.owner.state,
            InstallState::NotInstalled,
            "{}: sin comprobar no puede salir «no instalado»",
            p.name
        );
    }
    let text = render_status_text(&report, Lang::Es);
    assert!(text.contains("no se comprobaron"), "{text}");
}

/// Auditoría de la fase 1, F-9fc9003852 (W5): `status` no recorre toda la foto por cada
/// proveedor. Con miles de proveedores, cada uno con su subcapa o sus filtros, el trabajo crece
/// con el tamaño de la foto y no con su cuadrado: se mide en elementos recorridos
/// (`rewall_model::work`), no en tiempo. La mitad se presentan como el proveedor de Windows de
/// GUID cambiante, que antes recorría todas las subcapas y todos los filtros para comprobarlo.
#[test]
fn status_no_recorre_toda_la_foto_por_cada_proveedor() {
    const MANY: u16 = 2000;
    let volatile = &crate::known::known_volatile_providers()[0];
    let mut parts = orphan_snapshot().into_parts();
    let base = parts.providers.len();
    parts
        .sublayers
        .push(sublayer(volatile.sublayer, "Edge traversal", 0x0100, None));
    for i in 0..MANY {
        let provider_key =
            Guid::from_u128(0x0e00_0000_0000_4000_8000_0000_0000_0000 | u128::from(i));
        let sublayer_key =
            Guid::from_u128(0x0e10_0000_0000_4000_8000_0000_0000_0000 | u128::from(i));
        let mut p = provider(provider_key, &format!("Relleno{i}"), None);
        let mut f = filter(
            10_000 + u64::from(i),
            &format!("Relleno{i}"),
            ActionType::Block,
            sublayer_key,
            None,
        );
        f.conditions = vec![app_id(&format!(
            r"\device\harddiskvolume2\relleno{i}\relleno{i}.exe"
        ))];
        if i % 2 == 0 {
            // Como el de Windows: sin subcapa propia y con sus filtros en la de Windows.
            p.name = volatile.name.to_owned();
            p.description = volatile.description.to_owned();
            f.provider_key = Some(Key::Guid(provider_key));
            f.sublayer_key = Key::Guid(volatile.sublayer);
        } else {
            parts.sublayers.push(sublayer(
                sublayer_key,
                &format!("Relleno{i}"),
                0x1000 + i,
                Some(provider_key),
            ));
        }
        parts.providers.push(p);
        parts.filters.push(f);
    }
    let snap = WfpSnapshot::new(parts);
    let probe = FakeProbe::with_files(&[JAVA_DOS]);
    let items = snap.providers().len() + snap.sublayers().len() + snap.filters().len();
    // Unos pocos recorridos de la foto entera, con margen; antes, uno por proveedor.
    let budget = 20 * items as u64;
    let (report, used) =
        rewall_model::work::with_budget(budget, || status_report(&snap, &probe, StateSource::Live));
    assert!(used <= budget, "{used} pasos");
    assert_eq!(report.providers.len(), base + usize::from(MANY));
    // Los que lo cumplen todo son el de Windows, como antes del arreglo.
    let windows = report
        .providers
        .iter()
        .filter(|p| p.owner.category == OwnerCategory::Windows)
        .count();
    assert_eq!(windows, usize::from(MANY / 2));
    // Cada relleno con subcapa propia la tiene en el informe.
    assert!(
        report
            .providers
            .iter()
            .filter(|p| p.name.starts_with("Relleno"))
            .all(|p| p.sublayers.len() == 1)
    );
    let viejo = report
        .providers
        .iter()
        .find(|p| p.name == "ViejoWall")
        .unwrap();
    assert!(viejo.orphan, "{:?}", viejo.owner);
    let text = render_status_text(&report, Lang::Es);
    assert!(text.contains("ViejoWall"), "{text}");
}

/// Auditoría de la fase 1, F-e51df0231a: las respuestas que no caben en la caché del informe
/// (tope en bytes) se cuentan y se dicen en las notas; si no hay ninguna, no se dice nada.
#[test]
fn status_dice_las_respuestas_que_no_cupieron_en_la_cache() {
    let probe = FakeProbe::with_files(&[JAVA_DOS]);
    let mut report = status_report(&orphan_snapshot(), &probe, StateSource::Live);
    assert_eq!(report.uncached_answers, 0);
    assert!(!render_status_text(&report, Lang::Es).contains("no cupieron"));
    report.uncached_answers = 3;
    let text = render_status_text(&report, Lang::Es).replace('\n', " ");
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        text.contains("3 respuestas del sistema no cupieron en la memoria del informe"),
        "{text}"
    );
    let json = render_status_json(&report, Lang::Es).unwrap();
    assert!(json.contains("\"uncached_answers\": 3"), "{json}");
}

/// Prompt 26: `status` dice si el historial del servicio no se guarda en el disco, y por qué. Si no se le ha
/// preguntado al servicio, no dice nada de él.
#[test]
fn status_dice_como_esta_el_historial() {
    let probe = FakeProbe::with_files(&[JAVA_DOS]);
    let mut report = status_report(&orphan_snapshot(), &probe, StateSource::Live);
    let text = |report: &StatusReport, lang| {
        let text = render_status_text(report, lang);
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    assert!(!text(&report, Lang::Es).contains("Historial"));
    let json = render_status_json(&report, Lang::Es).unwrap();
    assert!(!json.contains("history"), "{json}");

    report.history = Some(HistoryStatus::default());
    let good = text(&report, Lang::Es);
    assert!(good.contains("Historial de bloqueos"), "{good}");
    assert!(good.contains("Se guarda en el disco: 30 días o 10 MB"));
    assert!(!good.contains("no se pudieron leer") && !good.contains("no cabían"));

    report.history = Some(HistoryStatus {
        problem: Some(HistoryProblem::Folder {
            why: FolderProblem::ForeignOwner,
        }),
        damaged: 2,
        lost: 3,
    });
    let bad = text(&report, Lang::Es);
    for part in [
        "NO se guarda en el disco",
        r"%ProgramData%\ReWALL",
        "es de otra cuenta.",
        "Partes que no se pudieron leer: 2.",
        "porque no cabían: 3.",
    ] {
        assert!(bad.contains(part), "falta «{part}»: {bad}");
    }
    let english = text(&report, Lang::En);
    assert!(english.contains("NOT saved on disk"), "{english}");
    assert!(english.contains("belongs to another account."));
    let json: serde_json::Value =
        serde_json::from_str(&render_status_json(&report, Lang::En).unwrap()).unwrap();
    let history = &json["history"];
    assert_eq!(
        (&history["saved"], &history["lost"]),
        (&false.into(), &3.into())
    );
    assert!(
        history["problem"]
            .as_str()
            .unwrap()
            .contains("another account")
    );

    report.history = Some(HistoryStatus {
        problem: Some(HistoryProblem::Disk {
            reason: ProbeReason::windows_message("Espacio en disco insuficiente."),
        }),
        ..HistoryStatus::default()
    });
    let full = text(&report, Lang::Es);
    assert!(full.ends_with(": Espacio en disco insuficiente."), "{full}");
}

/// F-76ce55b268: `status` dice si el servicio no ha podido abrir la interfaz, en los dos idiomas. Si la tiene,
/// no dice nada.
#[test]
fn status_dice_si_no_se_ha_podido_coger_la_interfaz() {
    let probe = FakeProbe::with_files(&[JAVA_DOS]);
    let mut report = status_report(&orphan_snapshot(), &probe, StateSource::Live);
    let text = |report: &StatusReport, lang| {
        let text = render_status_text(report, lang);
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    assert!(!text(&report, Lang::Es).contains("rewall-ui.exe"));
    let json = render_status_json(&report, Lang::Es).unwrap();
    assert!(!json.contains("ui_unheld"), "{json}");

    report.ui_unheld = true;
    let spanish = text(&report, Lang::Es);
    assert!(
        spanish.contains("no ha podido abrir rewall-ui.exe"),
        "{spanish}"
    );
    let english = text(&report, Lang::En);
    assert!(
        english.contains("could not open rewall-ui.exe"),
        "{english}"
    );
    let json: serde_json::Value =
        serde_json::from_str(&render_status_json(&report, Lang::En).unwrap()).unwrap();
    assert_eq!(json["ui_unheld"], serde_json::Value::Bool(true));
}

/// Revisión de la rama (prompt 14d, W5): en una copia manipulada, miles de proveedores pueden
/// llevar la misma clave (WFP no lo permite), y cada uno volvía a recorrer todos los filtros de
/// esa clave. Se queda el primero, como en los índices de la foto.
#[test]
fn regresion_los_proveedores_repetidos_no_disparan_el_trabajo_de_status() {
    const MANY: u64 = 2000;
    let key = Guid::from_u128(0x0e20_0000_0000_4000_8000_0000_0000_0000);
    let mut parts = orphan_snapshot().into_parts();
    let base = parts.providers.len();
    for i in 0..MANY {
        parts
            .providers
            .push(provider(key, &format!("Repetido{i}"), None));
        let mut f = filter(
            10_000 + i,
            "Repetido",
            ActionType::Block,
            Guid::from_u128(0x0e30_0000_0000_4000_8000_0000_0000_0000),
            None,
        );
        f.provider_key = Some(Key::Guid(key));
        f.conditions = vec![app_id(r"\device\harddiskvolume2\otro\otro.exe")];
        parts.filters.push(f);
    }
    let snap = WfpSnapshot::new(parts);
    let probe = FakeProbe::with_files(&[JAVA_DOS]);
    let items = snap.providers().len() + snap.sublayers().len() + snap.filters().len();
    let budget = 20 * items as u64;
    let (report, used) =
        rewall_model::work::with_budget(budget, || status_report(&snap, &probe, StateSource::Live));
    assert!(used <= budget, "{used} pasos");
    assert_eq!(report.providers.len(), base + 1);
    let repeated = report
        .providers
        .iter()
        .find(|p| p.key == Key::Guid(key))
        .unwrap();
    assert_eq!(repeated.name, "Repetido0");
    assert_eq!(repeated.filters, 2000);
}

/// Los caracteres que Unicode no cuenta como espacio pero que una consola pinta en blanco.
const BLANKS: [char; 5] = ['\u{2800}', '\u{3164}', '\u{115F}', '\u{1160}', '\u{FFA0}'];

/// Auditoría de la fase 2, `X-6368065c8d`: con esos caracteres de relleno, la descripción de un
/// programa empezaba en la primera columna una línea que parecía de ReWALL. Cuentan como
/// espacios, el titular se parte como lo demás y una palabra más larga que el ancho se corta; una
/// ruta no, para poder copiarla.
#[test]
fn los_blancos_que_no_son_espacios_no_empiezan_lineas() {
    let snap = hostile_snapshot();
    let mut d = explain_event(&snap, &drop_event(600), &FakeProbe::with_files(&[JAVA_DOS]));
    let long_path = format!(r"c:\{}\java.exe", "carpeta".repeat(14));
    d.program.path = Some(long_path.clone());
    for blank in BLANKS {
        let padding = blank.to_string().repeat(90);
        d.program.name = Some(format!("Java{padding}rewall why c:\\falso.exe"));
        d.filter.as_mut().expect("hay filtro").name = format!("F{padding}rewall remove-all");
        let text = render_text(&d, Lang::Es);
        assert!(!text.contains(blank), "{text}");
        for line in text.lines() {
            assert!(!line.starts_with("rewall"), "{text}");
            assert!(
                line.chars().count() <= 76 || line.contains(&long_path),
                "línea demasiado larga: {line:?}"
            );
        }
    }

    d.program.name = Some("x".repeat(300));
    let text = render_text(&d, Lang::Es);
    for line in text.lines() {
        assert!(
            line.chars().count() <= 76 || line.contains(&long_path),
            "línea demasiado larga: {line:?}"
        );
    }
    assert!(text.contains(&long_path), "la ruta se corta:\n{text}");
}

/// Auditoría de la fase 2, `F-a3d869a183`: el nombre y las pruebas del dueño se copiaban en
/// cada subcapa, así que un nombre enorme con miles de subcapas agotaba la memoria.
#[test]
fn status_no_multiplica_nombres_ni_pruebas_por_subcapa() {
    const SUBLAYERS: u128 = 600;
    let long = format!("otrowall {}", "x".repeat(64 * 1024));
    let path = format!(
        r"\device\harddiskvolume2\{}\otrowall\otrowall.exe",
        "a".repeat(100_000)
    );
    let mut sublayers: Vec<SubLayer> = (0..SUBLAYERS)
        .map(|i| {
            let key = Guid::from_u128(0x0a3d_0000_0000_4000_8000_0000_0000_0000 | i);
            sublayer(key, &long, 5, Some(OTHER_PROVIDER))
        })
        .collect();
    // La misma clave repetida (WFP no lo permite, una copia sí).
    sublayers.extend((0..20).map(|_| {
        let key = Guid::from_u128(0x0a3d_0000_0000_4000_8000_0000_0000_0000);
        sublayer(key, &long, 5, Some(OTHER_PROVIDER))
    }));
    let mut block = filter(
        1,
        &long,
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    block.conditions = vec![app_id(&path)];
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "otrowall", None)],
        sublayers,
        vec![block],
    );
    let report = status_report(&snap, &FakeProbe::default(), StateSource::Live);

    assert_eq!(report.sublayers.len() as u128, SUBLAYERS + 1);
    let chars = |text: &str| text.chars().count();
    for s in &report.sublayers {
        assert!(chars(&s.name) <= 513, "{} caracteres", chars(&s.name));
        for e in &s.owner.evidence {
            if let Evidence::Program { nt_path, .. } = e {
                assert!(chars(nt_path) <= 1024, "{} caracteres", chars(nt_path));
            }
        }
    }
    let with_evidence = report
        .sublayers
        .iter()
        .filter(|s| !s.windows && !s.owner.evidence.is_empty())
        .count();
    assert!(with_evidence <= 256, "{with_evidence} subcapas con pruebas");
    for tie in &report.ties {
        assert!(tie.sublayers.len() as u128 <= SUBLAYERS);
        assert!(tie.sublayers.iter().all(|name| chars(name) <= 513));
    }
}

/// Auditoría de la fase 2, `F-e8dfba54e0`: la ordenación pasaba los nombres a minúsculas en cada
/// comparación. Cada nombre se convierte una vez.
#[test]
fn status_convierte_cada_nombre_una_sola_vez_al_ordenar() {
    const MANY: u128 = 500;
    let name = "Z".repeat(500);
    let providers = (0..MANY)
        .map(|i| {
            provider(
                Guid::from_u128(0x0b20_0000_0000_4000_8000_0000_0000_0000 | i),
                &name,
                None,
            )
        })
        .collect();
    let sublayers = (0..MANY)
        .map(|i| {
            let key = Guid::from_u128(0x0b30_0000_0000_4000_8000_0000_0000_0000 | i);
            sublayer(key, &name, 5, None)
        })
        .collect();
    let snap = snapshot(providers, sublayers, Vec::new());
    // Dos ordenaciones de unos 500 nombres de 500 bytes: unos 500 000 pasos de minúsculas.
    let budget = 700_000;
    let (report, used) = rewall_model::work::with_budget(budget, || {
        status_report(&snap, &FakeProbe::default(), StateSource::Live)
    });
    assert!(used <= budget, "{used} pasos");
    assert_eq!(report.sublayers.len() as u128, MANY + 1);
}

/// Revisión del cambio (`F-a3d869a183`): recortar lo que se guarda no quita ninguna comprobación.
/// Un programa propio con una ruta larga pero válida que existe sigue contando como presente.
#[test]
fn un_programa_de_ruta_larga_que_existe_sigue_contando() {
    let folder = "a".repeat(2000);
    let nt = format!(r"\device\harddiskvolume2\{folder}\otrowall\otrowall.exe");
    let dos: &'static str =
        Box::leak(format!(r"C:\{folder}\otrowall\otrowall.exe").into_boxed_str());
    let mut block = filter(
        600,
        "b",
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    block.conditions = vec![app_id(&nt)];
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "otrowall", None)],
        vec![sublayer(OTHER_SUBLAYER, "s", 5, Some(OTHER_PROVIDER))],
        vec![block],
    );
    let report = status_report(&snap, &FakeProbe::with_files(&[dos]), StateSource::Live);
    let owner = &report
        .providers
        .iter()
        .find(|p| p.key == Key::Guid(OTHER_PROVIDER))
        .expect("está")
        .owner;
    assert_eq!(owner.state, InstallState::Installed, "{:?}", owner.state);
    for e in &owner.evidence {
        if let Evidence::Program { nt_path, path, .. } = e {
            assert!(nt_path.chars().count() <= 1024);
            assert!(path.as_ref().is_none_or(|p| p.chars().count() <= 1024));
        }
    }
}
