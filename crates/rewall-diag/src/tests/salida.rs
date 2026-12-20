//! Tests de lo que se imprime (prompt 13): los textos de fuera salen limpios (revisión de
//! seguridad del prompt 11, `THREAT-MODEL.md`: los nombres de la API en vivo pueden traer ESC y
//! cambios de dirección), la sección "Detalles", la orden que la enseña y el informe de
//! `rewall status` (R10: huérfanos destacados, pesos y empates). Lo que esperan sale del prompt
//! 13 y de `PLANS.md`, no del código.

use super::*;
use crate::{
    EventCollection, StateSource, TextOptions, render_status_json, render_status_text,
    render_text_with, status_report,
};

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

    let text = render_text(&d);
    assert_clean(&text);
    // El nombre se sigue leyendo, sin el ESC ni el cambio de dirección.
    assert!(text.contains("Evil [31mWallexe.gpj"), "{text}");

    let details = render_text_with(
        &d,
        &TextOptions {
            details: true,
            details_command: Some("rewall why x\u{1b}[2J --details".into()),
        },
    );
    assert_clean(&details);
    assert!(details.contains("Detalles"), "{details}");

    let with_command = render_text_with(
        &d,
        &TextOptions {
            details: false,
            details_command: Some("rewall why x\u{1b}[2J\u{202E} --details".into()),
        },
    );
    assert_clean(&with_command);

    // El JSON se lee igual, pero no lleva los caracteres tal cual.
    let json = render_json(&d).unwrap();
    assert!(
        !json.contains('\u{1b}') && !json.contains('\u{202E}'),
        "{json}"
    );
    let back: Diagnosis = serde_json::from_str(&json).unwrap();
    assert_eq!(back, d);
    assert_eq!(back.filter.as_ref().unwrap().name, EVIL);
}

#[test]
fn status_tambien_limpia_los_nombres() {
    let snap = hostile_snapshot();
    let report = status_report(&snap, &FakeProbe::default(), StateSource::Live);
    let text = render_status_text(&report);
    assert_clean(&text);
    let json = render_status_json(&report).unwrap();
    assert!(
        !json.contains('\u{1b}') && !json.contains('\u{202E}'),
        "{json}"
    );
    let back: crate::StatusReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back, report);
}

#[test]
fn los_detalles_dan_identificadores_claves_pesos_y_pruebas() {
    let snap = orphan_snapshot();
    let d = explain_event(&snap, &drop_event(600), &FakeProbe::with_files(&[JAVA_DOS]));
    let text = render_text_with(
        &d,
        &TextOptions {
            details: true,
            details_command: Some("rewall why java --details".into()),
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
        &TextOptions {
            details: false,
            details_command: Some("rewall why java --details".into()),
        },
    );
    let expected = format!(
        "{}. Ver los detalles: rewall why java --details",
        d.actions.len() + 1
    );
    assert!(text.contains(&expected), "{text}");
    // Sin opciones, el texto es el de siempre.
    assert_eq!(
        render_text_with(&d, &TextOptions::default()),
        render_text(&d)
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

    let text = render_status_text(&report);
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
    let text = render_status_text(&report);
    assert!(text.contains("APAGADA"), "{text}");
    assert!(
        text.contains("netsh wfp set options netevents=on"),
        "{text}"
    );
    report.events = Some(EventCollection::On {
        keywords: Vec::new(),
    });
    assert!(render_status_text(&report).contains("Activa"));
    // En vivo no hay nota de copia.
    assert!(!render_status_text(&report).contains("Notas"));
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
                matches!(e, Evidence::ServiceUnchecked { error, .. } if error.contains("demasiados"))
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
    let text = render_status_text(&report);
    assert!(text.contains("no se comprobaron"), "{text}");
}
