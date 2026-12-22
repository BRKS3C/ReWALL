//! Una regla de otro cortafuegos que permite el programa y que Windows no aplica porque su ruta
//! solo se diferencia en las mayúsculas (prompt 20, D14). Lo que esperan sale del prompt 20 y de
//! `PLANS.md` ("Fase 2 — Servicio y avisos" y D14), no del código.

use super::*;
use crate::{KnownName, Note, OwnerName};

/// La ruta como la escribe el kernel en el appId (con la `ñ`).
const KERNEL: &str = r"\device\harddiskvolume2\carpeta ñandú\x.exe";
/// La misma, como la deja `FwpmGetAppIdFromFileName0` en la regla (con la `Ñ`).
const RULE: &str = r"\device\harddiskvolume2\carpeta Ñandú\x.exe";

const BLOCK: u64 = 700;
const ALLOW: u64 = 701;

/// Un permiso de ViejoWall con más peso que su bloqueo general, para el programa `path`.
fn allow(id: u64, path: &str) -> Filter {
    let mut f = filter(
        id,
        &format!("Allow {id}"),
        ActionType::Permit,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    );
    f.weight = RequestedWeight::Range(9);
    f.effective_weight = 9 << 60;
    f.conditions = vec![app_id(path)];
    f
}

/// ViejoWall: un bloqueo general y lo que se le pase.
fn old_wall(filters: Vec<Filter>) -> WfpSnapshot {
    let mut all = vec![filter(
        BLOCK,
        "ViejoWall catch-all",
        ActionType::Block,
        OTHER_SUBLAYER,
        Some(OTHER_PROVIDER),
    )];
    all.extend(filters);
    snapshot(
        vec![provider(OTHER_PROVIDER, "ViejoWall", None)],
        vec![sublayer(
            OTHER_SUBLAYER,
            "ViejoWall sublayer",
            0x1000,
            Some(OTHER_PROVIDER),
        )],
        all,
    )
}

/// Un descarte del programa `path` por el filtro `filter_id`.
fn drop_of(path: &str, filter_id: u64) -> NetEvent {
    NetEvent {
        app_id: Some(path.into()),
        ..drop_event(filter_id)
    }
}

fn explain_drop(snap: &WfpSnapshot, path: &str) -> Diagnosis {
    explain_event(snap, &drop_of(path, BLOCK), &FakeProbe::default())
}

fn explain_path(snap: &WfpSnapshot, path: &str) -> Diagnosis {
    explain_program(snap, &Query::outbound_tcp(path), &FakeProbe::default())
}

/// La nota de la regla que no casa por las letras, si está.
fn letter_case(d: &Diagnosis) -> Option<&Note> {
    let mut found = d
        .notes
        .iter()
        .filter(|n| matches!(n, Note::PermitLetterCase { .. }));
    let note = found.next();
    assert_eq!(found.next(), None, "la nota sale una vez: {:?}", d.notes);
    note
}

fn expected(filter_id: u64, letter: char, more: usize) -> Note {
    Note::PermitLetterCase {
        filter_id,
        filter_name: format!("Allow {filter_id}"),
        owner: OwnerName::Given("ViejoWall".into()),
        letter,
        more,
    }
}

#[test]
fn un_permiso_que_solo_cambia_en_la_n_se_dice_y_no_cambia_el_veredicto() {
    let snap = old_wall(vec![allow(ALLOW, RULE)]);
    // Con un descarte, sin él, y con la ruta que da `dos_to_nt_path` (con la `Ñ`, igual que la de
    // la regla: aun así no casa, porque el kernel la escribe con la `ñ`).
    for d in [
        explain_drop(&snap, KERNEL),
        explain_path(&snap, KERNEL),
        explain_path(&snap, RULE),
    ] {
        assert_eq!(d.verdict, Verdict::Blocked);
        assert_eq!(d.filter_id, Some(BLOCK), "la regla sigue sin casar");
        assert!(d.simulation.iter().all(|s| s.exceptions.is_empty()));
        assert_eq!(letter_case(&d), Some(&expected(ALLOW, 'Ñ', 0)));
        // La regla existe, de quién es y por qué Windows no la aplica.
        let text = flat_text(&d);
        for part in [
            "«Allow 701»",
            "filtro 701, dueño: ViejoWall",
            "Windows no la aplica",
            "letra a letra",
            "«Ñ» en vez de «ñ»",
        ] {
            assert!(text.contains(part), "falta «{part}»: {text}");
        }
        assert!(!text.contains("en el mismo caso"), "{text}");
        check_text_width(&d);
        let text = render_text(&d, Lang::En);
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for part in [
            "“Allow 701”",
            "filter 701, owner: ViejoWall",
            "Windows does not apply it",
            "letter by letter",
            "“Ñ” instead of “ñ”",
        ] {
            assert!(text.contains(part), "falta «{part}»: {text}");
        }
    }
}

/// El paso 9 lo contaba como un permiso para otro programa: "por eso esos sí tienen internet
/// (x.exe)", cuando x.exe es justo el que no lo tiene.
#[test]
fn ese_permiso_no_se_cuenta_como_de_otro_programa() {
    let d = explain_drop(&old_wall(vec![allow(ALLOW, RULE)]), KERNEL);
    let text = flat_text(&d);
    assert!(!text.contains("por eso esos sí"), "{text}");
    let others = d.others.expect("hay uno para el programa");
    assert_eq!((others.permits, others.programs), (0, 0));
    assert_eq!(others.own, 1);
    assert!(others.examples.is_empty());

    // Con uno que sí es de otro programa, solo se cuenta ese.
    let snap = old_wall(vec![allow(ALLOW, RULE), allow(702, CURL)]);
    let others = explain_drop(&snap, KERNEL).others.expect("paso 9");
    assert_eq!((others.permits, others.programs, others.own), (1, 1, 1));
    assert_eq!(others.examples, ["curl.exe"]);
}

#[test]
fn una_mayuscula_ascii_en_la_regla_tambien_se_dice() {
    // WFP tampoco casa un filtro con mayúsculas ASCII (D14).
    let rule = r"\device\harddiskvolume2\Program Files\nodejs\node.exe";
    let d = explain_drop(&old_wall(vec![allow(ALLOW, rule)]), NODE);
    assert_eq!(letter_case(&d), Some(&expected(ALLOW, 'P', 0)));
}

#[test]
fn si_la_diferencia_es_otra_que_las_mayusculas_no_se_dice() {
    let folder = |name: &str| format!(r"\device\harddiskvolume2\{name}\x.exe");
    for (rule, program) in [
        // Otra letra, aunque se parezca, y otra letra además de la mayúscula.
        ("carpeta nandú", "carpeta ñandú"),
        ("carpeta Ñandu", "carpeta ñandú"),
        ("carpeta Ñandú 2", "carpeta ñandú"),
        ("carpeta Ñand", "carpeta ñandú"),
        // El signo Kelvin no es la `k`, ni el Ohm la omega: para NTFS son otra carpeta.
        ("\u{212a}eepass", "keepass"),
        ("\u{2126}", "\u{3c9}"),
        // La İ turca no es la `i`.
        ("\u{130}", "i"),
        // La misma ruta: la regla casa.
        ("carpeta ñandú", "carpeta ñandú"),
    ] {
        let snap = old_wall(vec![allow(ALLOW, &folder(rule))]);
        for d in [
            explain_drop(&snap, &folder(program)),
            explain_path(&snap, &folder(program)),
        ] {
            assert_eq!(letter_case(&d), None, "{rule} / {program}");
        }
    }
    // Una letra que no se sabe cómo escribe el kernel no se da por una mayúscula de más.
    let program = folder("\u{2126}");
    let d = explain_drop(&old_wall(vec![allow(ALLOW, &folder("\u{3c9}"))]), &program);
    assert_eq!(letter_case(&d), None);
}

#[test]
fn solo_se_dice_de_un_permiso_que_valdria_para_la_conexion() {
    let port = |f: &mut Filter, port: u16| {
        f.conditions.push(Condition {
            field: Key::Guid(wk::FWPM_CONDITION_IP_REMOTE_PORT),
            match_type: MatchType::Equal,
            value: ConditionValue::U16(port),
        });
    };
    // El descarte va al 443: una regla para el 8080 no le habría dado paso.
    let mut other_port = allow(ALLOW, RULE);
    port(&mut other_port, 8080);
    let snap = old_wall(vec![other_port]);
    assert_eq!(letter_case(&explain_drop(&snap, KERNEL)), None);
    // Sin descarte no se sabe el puerto, y para algunas conexiones sí valdría.
    let d = explain_path(&snap, KERNEL);
    assert_eq!(letter_case(&d), Some(&expected(ALLOW, 'Ñ', 0)));
    let mut same_port = allow(ALLOW, RULE);
    port(&mut same_port, 443);
    let d = explain_drop(&old_wall(vec![same_port]), KERNEL);
    assert_eq!(letter_case(&d), Some(&expected(ALLOW, 'Ñ', 0)));

    // Apagado, de arranque, de otra capa, que bloquea o para todos menos ese programa.
    let rejected: [fn(&mut Filter); 5] = [
        |f| f.flags = Flags::new(rewall_model::flags::filter::DISABLED),
        |f| f.flags = Flags::new(rewall_model::flags::filter::BOOTTIME),
        |f| f.layer_key = Key::Guid(wk::FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        |f| f.action = FilterAction::new(ActionType::Block),
        |f| f.conditions[0].match_type = MatchType::NotEqual,
    ];
    for (i, change) in rejected.iter().enumerate() {
        let mut f = allow(ALLOW, RULE);
        change(&mut f);
        let d = explain_drop(&old_wall(vec![f]), KERNEL);
        assert_eq!(letter_case(&d), None, "caso {i}");
    }
}

#[test]
fn si_el_programa_no_esta_bloqueado_no_se_dice() {
    let mut everyone = allow(702, KERNEL);
    everyone.conditions.clear();
    let d = explain_path(&old_wall(vec![allow(ALLOW, RULE), everyone]), KERNEL);
    assert_eq!(d.verdict, Verdict::Permitted);
    assert_eq!(letter_case(&d), None);
}

#[test]
fn una_regla_para_una_carpeta_entera_tambien_se_dice() {
    let mut f = allow(ALLOW, r"\device\harddiskvolume2\carpeta Ñandú\");
    f.conditions[0].match_type = MatchType::Prefix;
    let d = explain_drop(&old_wall(vec![f]), KERNEL);
    assert_eq!(letter_case(&d), Some(&expected(ALLOW, 'Ñ', 0)));
}

#[test]
fn con_varias_se_cita_la_que_windows_miraria_antes_y_se_cuentan_las_demas() {
    let mut light = allow(ALLOW, RULE);
    light.effective_weight = 1;
    let snap = old_wall(vec![light.clone(), allow(702, RULE)]);
    let d = explain_drop(&snap, KERNEL);
    assert_eq!(letter_case(&d), Some(&expected(702, 'Ñ', 1)));
    assert!(flat_text(&d).contains("Hay otra regla en el mismo caso."));

    let snap = old_wall(vec![light, allow(702, RULE), allow(703, RULE)]);
    let d = explain_drop(&snap, KERNEL);
    assert_eq!(letter_case(&d), Some(&expected(702, 'Ñ', 2)));
    assert!(flat_text(&d).contains("Hay otras 2 reglas en el mismo caso."));
}

#[test]
fn el_dueno_de_la_regla_puede_no_ser_el_del_bloqueo() {
    // Bloquea ViejoWall y la regla es del Firewall de Windows, que ReWALL nombra en cada idioma.
    let mut f = allow(ALLOW, RULE);
    f.sublayer_key = Key::Guid(wk::FWPM_SUBLAYER_MPSSVC_WF);
    f.provider_key = Some(Key::Guid(wk::FWPM_PROVIDER_MPSSVC_WF));
    let d = explain_drop(&old_wall(vec![f]), KERNEL);
    assert!(
        matches!(
            letter_case(&d),
            Some(Note::PermitLetterCase {
                owner: OwnerName::Known(KnownName::WindowsFirewall),
                ..
            })
        ),
        "{:?}",
        d.notes
    );
    assert!(flat_text(&d).contains("filtro 701, dueño: Firewall de Windows"));
}

#[test]
fn con_el_filtro_ya_desaparecido_tambien_se_dice() {
    let snap = old_wall(vec![allow(ALLOW, RULE)]);
    let d = explain_event(&snap, &drop_of(KERNEL, 4242), &FakeProbe::default());
    assert_eq!(d.case, Some(Case::FilterGone));
    assert_eq!(letter_case(&d), Some(&expected(ALLOW, 'Ñ', 0)));
}

#[test]
fn con_una_app_de_la_store_sin_capacidad_no_se_dice() {
    // La bloquea Windows por lo que declara la app: ninguna regla lo cambiaría.
    let mut event = drop_of(KERNEL, BLOCK);
    event.kind = NetEventKind::CapabilityDrop {
        capability: 0,
        filter_id: BLOCK,
        is_loopback: false,
    };
    let snap = old_wall(vec![allow(ALLOW, RULE)]);
    let d = explain_event(&snap, &event, &FakeProbe::default());
    assert_eq!(d.case, Some(Case::Capability));
    assert_eq!(letter_case(&d), None);
}

/// El nombre de la regla lo escribe otro (P3): no puede empezar una línea que parezca de ReWALL.
#[test]
fn el_nombre_de_la_regla_sale_limpio() {
    let mut f = allow(ALLOW, RULE);
    f.name = "Allow\n\n  Qué se puede hacer\u{1b}[2J\u{202e}".into();
    let d = explain_drop(&old_wall(vec![f]), KERNEL);
    let text = render_text(&d, Lang::Es);
    assert!(!text.contains(['\u{1b}', '\u{202e}']), "{text:?}");
    let headings = text
        .lines()
        .filter(|l| l.trim() == "Qué se puede hacer")
        .count();
    assert_eq!(headings, 1, "{text}");
}
