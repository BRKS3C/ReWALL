use rewall_diag::{
    BlockStrength, Case, CategorySource, Diagnosis, FilterSummary, IdentityStatus, InstallState,
    KnownName, Note, OwnerCategory, OwnerName, OwnerStatus, Program, Verdict,
};
use rewall_ipc::{BlockBrief, BlockEntry, BlockId, Notice};
use rewall_model::{
    Guid, Key, Lang, ProgramIdentity, Signature, SignatureReason, SignatureSource, UtcTime,
};
use rewall_sys::ui::Toast;

use super::*;

const JAVA: &str = r"\device\harddiskvolume2\java\bin\java.exe";

fn program(nt_path: &str, exe: &str) -> Program {
    Program {
        nt_path: Some(nt_path.to_owned()),
        exe_name: Some(exe.to_owned()),
        ..Program::default()
    }
}

fn filter(name: &str) -> FilterSummary {
    FilterSummary {
        filter_id: 7,
        key: Key::from(Guid::from_u128(1)),
        name: name.to_owned(),
        description: String::new(),
        action: "FWP_ACTION_BLOCK".to_owned(),
        callout_key: None,
        flags: String::new(),
        weight_range: 0,
        effective_weight: 0,
        persistent: false,
        boot_time: false,
        disabled: false,
        conditions: Vec::new(),
    }
}

fn owner(name: &str, category: OwnerCategory, state: InstallState) -> OwnerStatus {
    OwnerStatus {
        name: OwnerName::Given(name.to_owned()),
        category,
        kind: None,
        identified_by: CategorySource::Unknown,
        state,
        evidence: Vec::new(),
    }
}

/// El caso D del incidente: amwall, desinstalado.
fn diagnosis() -> Diagnosis {
    Diagnosis {
        program: Program {
            name: Some("Java(TM) Platform SE binary".to_owned()),
            ..program(JAVA, "java.exe")
        },
        verdict: Verdict::Blocked,
        connection: None,
        query: None,
        filter_id: Some(7),
        layer: None,
        filter: Some(filter("amwall default-catch-all")),
        sublayer: None,
        provider: None,
        strength: Some(BlockStrength::Hard),
        arbitration: None,
        owner: Some(owner(
            "amwall",
            OwnerCategory::ThirdParty,
            InstallState::NotInstalled,
        )),
        others: None,
        simulation: Vec::new(),
        case: Some(Case::Orphan),
        actions: Vec::new(),
        notes: Vec::new(),
    }
}

fn entry(id: u64, diagnosis: Diagnosis, count: u64) -> BlockEntry {
    BlockEntry {
        id: BlockId(id),
        diagnosis,
        count,
        first_seen: UtcTime(0),
        last_seen: UtcTime(0),
        muted: false,
    }
}

fn shown(diagnosis: Diagnosis, lang: Lang) -> Toast {
    let notice = Notice::Block(Box::new(entry(5, diagnosis, 1)));
    match from_notice(&notice, lang) {
        Some(Message::Show(toast)) => toast,
        other => panic!("no es un aviso: {other:?}"),
    }
}

/// Lo que se lee, línea a línea.
fn lines(diagnosis: Diagnosis, lang: Lang) -> Vec<String> {
    shown(diagnosis, lang).lines
}

#[test]
fn caso_d_el_dueno_ya_no_esta() {
    assert_eq!(
        lines(diagnosis(), Lang::Es),
        [
            "Sin internet: Java(TM) Platform SE binary (java.exe)",
            "Lo bloquea amwall, que ya no está instalado.",
            "Filtro «amwall default-catch-all».",
        ]
    );
    assert_eq!(
        lines(diagnosis(), Lang::En),
        [
            "No internet: Java(TM) Platform SE binary (java.exe)",
            "Blocked by amwall, which is no longer installed.",
            "Filter “amwall default-catch-all”.",
        ]
    );
}

#[test]
fn se_dice_el_grado_de_certeza() {
    let mut d = diagnosis();
    d.owner = Some(owner(
        "amwall",
        OwnerCategory::ThirdParty,
        InstallState::ProbablyNotInstalled,
    ));
    assert_eq!(
        lines(d.clone(), Lang::Es)[1],
        "Lo bloquea amwall, que probablemente ya no está instalado."
    );
    assert_eq!(
        lines(d, Lang::En)[1],
        "Blocked by amwall, which is probably no longer installed."
    );
    // Si no se sabe, no se dice nada.
    let mut d = diagnosis();
    d.case = Some(Case::ForeignBelow);
    for state in [InstallState::Unknown, InstallState::Installed] {
        d.owner = Some(owner("Acme VPN", OwnerCategory::ThirdParty, state));
        assert_eq!(lines(d.clone(), Lang::Es)[1], "Lo bloquea Acme VPN.");
        assert_eq!(lines(d.clone(), Lang::En)[1], "Blocked by Acme VPN.");
    }
}

#[test]
fn cada_caso_dice_quien_lo_bloquea() {
    let case = |case, category, state| {
        let mut d = diagnosis();
        d.case = Some(case);
        d.owner = Some(owner("X", category, state));
        d
    };
    let both = |d: Diagnosis| {
        [
            lines(d.clone(), Lang::Es)[1..].to_vec(),
            lines(d, Lang::En)[1..].to_vec(),
        ]
    };
    use InstallState::{Installed, Unknown};
    use OwnerCategory::{Rewall, RewallTests, ThirdParty, Windows, WindowsFirewall};

    let a = case(Case::WindowsFirewall, WindowsFirewall, Installed);
    assert_eq!(
        both(a),
        [
            vec![
                "Lo bloquea el Firewall de Windows.",
                "Regla «amwall default-catch-all»."
            ],
            vec![
                "Blocked by Windows Firewall.",
                "Rule “amwall default-catch-all”."
            ],
        ]
    );
    let c = case(Case::ForeignAboveOrTie, ThirdParty, Installed);
    assert_eq!(both(c)[0][0], "Lo bloquea X.");

    let e = case(Case::Callout, ThirdParty, Unknown);
    let [es, en] = both(e);
    assert_eq!(es[0], "Lo decide un driver de X.");
    assert_eq!(en[0], "A driver from X decides.");
    let mut e = case(Case::Callout, ThirdParty, Unknown);
    e.owner = None;
    assert_eq!(both(e)[0][0], "Lo decide un driver.");

    let f = case(Case::Rewall, Rewall, Installed);
    let [es, en] = both(f);
    assert_eq!(
        es,
        [
            "Lo bloquea una regla de ReWALL.",
            "Regla «amwall default-catch-all»."
        ]
    );
    assert_eq!(
        en,
        [
            "Blocked by a ReWALL rule.",
            "Rule “amwall default-catch-all”."
        ]
    );

    let mut g = case(Case::FilterGone, ThirdParty, Unknown);
    g.filter = None;
    g.owner = None;
    assert_eq!(
        both(g.clone())[0],
        ["Lo bloqueó un filtro que ya no existe."]
    );
    assert_eq!(
        both(g)[1],
        ["It was blocked by a filter that no longer exists."]
    );

    let mut h = case(Case::Capability, Windows, Installed);
    h.owner = None;
    h.filter = None;
    let [es, en] = both(h);
    assert_eq!(
        es,
        ["Lo bloquea Windows: la app no declara que use la red."]
    );
    assert_eq!(
        en,
        ["Windows blocks it: the app does not declare that it uses the network."]
    );

    // Un componente de Windows y una prueba de ReWALL.
    let windows = case(Case::ForeignBelow, Windows, Installed);
    assert_eq!(both(windows)[0][0], "Lo bloquea Windows (X).");
    let tests = case(Case::ForeignBelow, RewallTests, Installed);
    assert_eq!(
        both(tests)[0][0],
        "Lo bloquea un filtro de los tests de ReWALL."
    );

    // Sin dueño ni filtro.
    let mut none = diagnosis();
    none.case = None;
    none.owner = None;
    none.filter = None;
    assert_eq!(both(none.clone())[0], ["No se sabe qué lo bloquea."]);
    assert_eq!(both(none)[1], ["It is not known what blocks it."]);
}

#[test]
fn el_nombre_del_dueno_conocido_va_en_el_idioma() {
    let mut d = diagnosis();
    d.case = Some(Case::ForeignBelow);
    d.owner = Some(OwnerStatus {
        name: OwnerName::Known(KnownName::Amwall),
        ..owner("", OwnerCategory::ThirdParty, InstallState::Installed)
    });
    assert_eq!(lines(d, Lang::Es)[1], "Lo bloquea amwall.");
}

#[test]
fn la_regla_que_no_casa_por_las_mayusculas_se_dice() {
    let mut d = diagnosis();
    d.notes.push(Note::PermitLetterCase {
        filter_id: 1,
        filter_name: "Allow java".to_owned(),
        owner: OwnerName::Given("amwall".to_owned()),
        letter: 'Ñ',
        more: 0,
    });
    assert_eq!(
        lines(d.clone(), Lang::Es)[2],
        "Filtro «amwall default-catch-all». Hay un permiso que Windows no aplica por las mayúsculas."
    );
    assert_eq!(
        lines(d, Lang::En)[2],
        "Filter “amwall default-catch-all”. A permit rule is ignored by Windows because of letter case."
    );
}

fn with_identity(signature: Signature) -> Diagnosis {
    let mut d = diagnosis();
    d.program.identity = Some(IdentityStatus::Known(ProgramIdentity {
        version: None,
        signature,
    }));
    d
}

#[test]
fn el_editor_solo_se_cita_si_la_firma_es_valida() {
    let signer = || Some("Oracle America, Inc.".to_owned());
    let valid = with_identity(Signature::Valid {
        signer: signer(),
        source: SignatureSource::Embedded,
    });
    assert_eq!(
        shown(valid.clone(), Lang::Es).foot,
        "Editor: Oracle America, Inc."
    );
    assert_eq!(
        shown(valid, Lang::En).foot,
        "Publisher: Oracle America, Inc."
    );
    for signature in [
        Signature::Invalid {
            signer: signer(),
            source: SignatureSource::Embedded,
            reason: SignatureReason::UserRoot,
        },
        Signature::Unsigned {
            catalog_checked: true,
        },
    ] {
        let toast = shown(with_identity(signature), Lang::Es);
        assert_eq!(toast.foot, "");
        assert!(!format!("{toast:?}").contains("Oracle"));
    }
}

#[test]
fn la_cuenta_se_pone_al_dia_sin_otro_aviso() {
    let valid = with_identity(Signature::Valid {
        signer: Some("Oracle".to_owned()),
        source: SignatureSource::Embedded,
    });
    let first = shown(valid.clone(), Lang::Es);
    let update = Notice::Update(Box::new(entry(5, valid, 7)));
    assert_eq!(
        from_notice(&update, Lang::Es),
        Some(Message::Update {
            tag: first.tag.clone(),
            foot: "Editor: Oracle · 7 veces".to_owned(),
        })
    );
    let update = Notice::Update(Box::new(entry(5, diagnosis(), 2)));
    let Some(Message::Update { foot, .. }) = from_notice(&update, Lang::En) else {
        panic!("no es una puesta al dia");
    };
    assert_eq!(foot, "2 times");
}

#[test]
fn el_mismo_programa_tiene_siempre_el_mismo_aviso() {
    let mut other_cause = diagnosis();
    other_cause.case = Some(Case::ForeignBelow);
    other_cause.filter = Some(filter("otro"));
    // La ruta que da WFP: sin mirar mayúsculas ASCII.
    other_cause.program.nt_path = Some(JAVA.to_uppercase());
    assert_eq!(
        shown(diagnosis(), Lang::Es).tag,
        shown(other_cause, Lang::En).tag
    );
    let mut another = diagnosis();
    another.program.nt_path = Some(r"\device\harddiskvolume2\curl.exe".to_owned());
    let tag = shown(another, Lang::Es).tag;
    assert_ne!(tag, shown(diagnosis(), Lang::Es).tag);
    assert!(tag.len() <= 64, "{tag}");
}

#[test]
fn los_botones_y_el_clic_no_llevan_datos_de_fuera() {
    let toast = shown(diagnosis(), Lang::Es);
    assert_eq!(
        toast.actions,
        [
            ("Ver por qué".to_owned(), "open=5".to_owned()),
            ("Silenciar este programa".to_owned(), "mute=5".to_owned()),
        ]
    );
    assert_eq!(toast.launch, "open=5");
    let en: Vec<String> = shown(diagnosis(), Lang::En)
        .actions
        .into_iter()
        .map(|(label, _)| label)
        .collect();
    assert_eq!(en, ["See why", "Mute this program"]);
    // Sin ruta no hay a quién silenciar.
    let mut store = diagnosis();
    store.program = Program {
        package_sid: Some("S-1-15-2-1".to_owned()),
        ..Program::default()
    };
    assert_eq!(
        shown(store.clone(), Lang::Es).actions,
        [("Ver por qué".to_owned(), "open=5".to_owned())]
    );
    assert_eq!(
        lines(store, Lang::Es)[0],
        "Sin internet: Una app de la Store"
    );
}

#[test]
fn los_nombres_de_fuera_se_limpian_y_se_cortan() {
    let mut d = diagnosis();
    let long = "a".repeat(5000);
    d.program = program(JAVA, "x.exe");
    d.program.name = Some(format!(
        "Ñ<image src=\"\\\\srv\\p\"/>&\r\n\u{202E}{long}\u{FFFF}"
    ));
    d.filter = Some(filter(&long));
    d.owner = Some(owner(
        &long,
        OwnerCategory::ThirdParty,
        InstallState::NotInstalled,
    ));
    let toast = shown(d, Lang::Es);
    for line in toast.lines.iter().chain([&toast.foot]) {
        assert!(line.chars().count() <= 200, "{}", line.chars().count());
        assert!(
            !line.contains(['\r', '\n', '\u{202E}', '\u{FFFF}']),
            "{line:?}"
        );
    }
    // Se ve entero quién lo bloquea y que ya no está.
    assert!(
        toast.lines[1].ends_with("…, que ya no está instalado."),
        "{}",
        toast.lines[1]
    );
    assert!(
        toast.lines[0].contains("Ñ<image src="),
        "{}",
        toast.lines[0]
    );
    assert!(toast.lines[0].ends_with("… (x.exe)"), "{}", toast.lines[0]);
}

#[test]
fn un_nombre_que_no_se_ve_no_deja_el_titulo_vacio() {
    let mut d = diagnosis();
    d.program = Program {
        name: Some("\u{200E}\u{2066}  ".to_owned()),
        ..program(JAVA, "\u{202E}")
    };
    assert_eq!(
        lines(d, Lang::Es)[0],
        "Sin internet: Un programa sin identificar"
    );
}

fn brief(id: u64, exe: &str) -> BlockBrief {
    BlockBrief {
        id: BlockId(id),
        program: program(&format!(r"\device\harddiskvolume2\{exe}"), exe),
    }
}

fn summary(blocks: Vec<BlockBrief>, more: u64, lang: Lang) -> Toast {
    match from_notice(&Notice::Many { blocks, more }, lang) {
        Some(Message::Show(toast)) => toast,
        other => panic!("no es un aviso: {other:?}"),
    }
}

#[test]
fn el_resumen_es_uno_solo_y_sin_botones() {
    let blocks = || {
        vec![
            brief(1, "a.exe"),
            brief(2, "b.exe"),
            brief(3, "A.exe"),
            brief(4, "c.exe"),
            brief(5, "d.exe"),
        ]
    };
    let es = summary(blocks(), 5, Lang::Es);
    assert_eq!(es.tag, "summary");
    assert_eq!(es.actions, []);
    // Pulsarlo abre la ventana, sin ningún bloqueo en concreto.
    assert_eq!(es.launch, "show");
    assert_eq!(
        es.lines,
        [
            "Varios programas sin internet",
            "Programas: a.exe, b.exe, c.exe y 6 más."
        ]
    );
    let en = summary(blocks(), 5, Lang::En);
    assert_eq!(
        en.lines,
        [
            "Several programs have no internet",
            "Programs: a.exe, b.exe, c.exe and 6 more."
        ]
    );
    assert_eq!(
        summary(vec![brief(1, "a.exe"), brief(2, "b.exe")], 0, Lang::Es).lines[1],
        "Programas: a.exe y b.exe."
    );
    assert_eq!(
        summary(Vec::new(), 4, Lang::Es).lines[1],
        "4 bloqueos nuevos."
    );
    assert_eq!(summary(Vec::new(), 1, Lang::En).lines[1], "1 new block.");
}

#[test]
fn los_argumentos_de_un_clic_se_leen_estrictos() {
    assert_eq!(activation("show"), Some(Activation::Show));
    assert_eq!(activation("show=1"), None);
    assert_eq!(activation("mute=5"), Some(Activation::Mute(BlockId(5))));
    assert_eq!(
        activation("open=18446744073709551615"),
        Some(Activation::Open(BlockId(u64::MAX)))
    );
    for bad in [
        "",
        "mute",
        "mute=",
        "mute=+5",
        "mute=-5",
        "mute= 5",
        "mute=5 ",
        "mute=5x",
        "MUTE=5",
        "mute=18446744073709551616",
        "permit=5",
        "mute=5&mute=6",
        "mute=000000000000000000000000005",
    ] {
        assert_eq!(activation(bad), None, "{bad:?}");
    }
}

#[test]
fn en_el_resumen_tampoco_empieza_una_linea_con_un_nombre_de_fuera() {
    let mut block = brief(1, "x");
    block.program.exe_name = None;
    block.program.name = Some("ms-resource:Titulo".to_owned());
    for lang in [Lang::Es, Lang::En] {
        for line in summary(vec![block.clone()], 0, lang).lines {
            assert!(!line.starts_with("ms-resource:"), "{line}");
        }
    }
}

/// Cualquier programa del usuario puede llamar al activador sin parar: lo que espera tiene tope.
#[test]
fn los_clics_que_esperan_tienen_tope() {
    let (click, clicks) = click_queue();
    for id in 0..10_000 {
        click(&format!("mute={id}"));
    }
    click("basura");
    let waiting: Vec<Activation> = clicks.try_iter().collect();
    assert_eq!(waiting.len(), MAX_CLICKS);
    assert_eq!(waiting[0], Activation::Mute(BlockId(0)));
    // Al atenderlos, vuelve a haber sitio.
    click("open=1");
    assert_eq!(clicks.try_recv(), Ok(Activation::Open(BlockId(1))));
}
