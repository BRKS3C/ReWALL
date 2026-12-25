//! Tests del dueño del filtro (prompt 09): de quién es, por la tabla de proveedores conocidos o
//! por su nombre, y si sigue instalado, con cada clase de prueba y sus combinaciones. Lo que
//! esperan sale de `PLANS.md` (pasos 6 y 7 de "Pasos para explicar un evento", R04 y
//! "Riesgos": nunca un sí o un no sin pruebas) y del punto 2 de "Desbloquear" en `SKILLS.md`
//! (solo lo huérfano se ofrece borrar), no del código.

use rewall_model::identity::{REWALL_SUBLAYER, TEST_PROVIDER, TEST_SUBLAYER};

use super::*;
use crate::owner::{MAX_UNINSTALL_MATCHES, decide};
use crate::{CategorySource, ProductKind, UninstallMatch};

/// GUID de amwall y simplewall (`tests/fixtures/README.md` y `SKILLS.md`).
const AMWALL_PROVIDER: Guid = Guid::from_u128(0xc6d7462a_f26f_4f18_9f35_5ed442a6d98e);
const AMWALL_SUBLAYER: Guid = Guid::from_u128(0xaf715b16_1777_40d4_a7ca_3ed388fa5201);
const SIMPLEWALL_PROVIDER: Guid = Guid::from_u128(0xb0d553e2_c6a0_4a9a_aeb8_c7524838d62f);
const SIMPLEWALL_SUBLAYER: Guid = Guid::from_u128(0x9fee6f59_b951_4f9a_b52f_133dcf7a4279);

const AMWALL_EXE: &str = r"C:\Program Files\amwall\amwall.exe";

fn entry(name: &str, publisher: Option<&str>) -> UninstallEntry {
    UninstallEntry {
        key_name: name.into(),
        display_name: name.into(),
        publisher: publisher.map(str::to_owned),
        display_version: Some("1.0".into()),
        ..UninstallEntry::default()
    }
}

/// Un bloqueo (filtro 700) de un proveedor sin servicio, en su subcapa de peso 0x1000.
fn blocked_by(provider_key: Guid, name: &str, description: &str) -> WfpSnapshot {
    let mut p = provider(provider_key, name, None);
    p.description = description.into();
    snapshot(
        vec![p],
        vec![sublayer(
            OTHER_SUBLAYER,
            "sublayer",
            0x1000,
            Some(provider_key),
        )],
        vec![filter(
            700,
            "bloqueo",
            ActionType::Block,
            OTHER_SUBLAYER,
            Some(provider_key),
        )],
    )
}

/// La foto de amwall en pequeño: su proveedor sin servicio, su subcapa y su catch-all.
fn amwall() -> WfpSnapshot {
    snapshot(
        vec![provider(AMWALL_PROVIDER, "amwall", None)],
        vec![sublayer(
            AMWALL_SUBLAYER,
            "amwall sublayer",
            0xFFFE,
            Some(AMWALL_PROVIDER),
        )],
        vec![filter(
            700,
            "amwall default-catch-all",
            ActionType::Block,
            AMWALL_SUBLAYER,
            Some(AMWALL_PROVIDER),
        )],
    )
}

fn owner_of(snap: &WfpSnapshot, probe: &FakeProbe) -> (Diagnosis, crate::OwnerStatus) {
    let d = explain_event(snap, &drop_event(700), probe);
    let owner = d.owner.clone().expect("dueño");
    (d, owner)
}

// ---------------------------------------------------------------------------------------------
// Quién es
// ---------------------------------------------------------------------------------------------

#[test]
fn la_tabla_reconoce_a_amwall_aunque_su_proveedor_se_llame_de_otra_forma() {
    let snap = blocked_by(AMWALL_PROVIDER, "xyz", "");
    let (_, owner) = owner_of(&snap, &FakeProbe::default());
    assert_eq!(owner.category, OwnerCategory::ThirdParty);
    assert_eq!(owner.kind, Some(ProductKind::Firewall));
    assert_eq!(
        owner.identified_by,
        CategorySource::Table {
            key: Key::Guid(AMWALL_PROVIDER)
        }
    );
    assert_eq!(owner.name.text(Lang::Es), "amwall");
}

#[test]
fn un_filtro_sin_proveedor_en_la_subcapa_de_simplewall_es_de_simplewall() {
    // Ni el filtro ni la subcapa dicen su proveedor: responde la subcapa (caso R05).
    let snap = snapshot(
        vec![],
        vec![sublayer(SIMPLEWALL_SUBLAYER, "simplewall", 0x1000, None)],
        vec![filter(
            700,
            "block",
            ActionType::Block,
            SIMPLEWALL_SUBLAYER,
            None,
        )],
    );
    let (d, owner) = owner_of(&snap, &FakeProbe::default());
    assert_eq!(owner.name.text(Lang::Es), "simplewall");
    assert_eq!(owner.kind, Some(ProductKind::Firewall));
    assert_eq!(
        owner.identified_by,
        CategorySource::Table {
            key: Key::Guid(SIMPLEWALL_SUBLAYER)
        }
    );
    assert!(flat_text(&d).contains("del cortafuegos simplewall"));
}

#[test]
fn la_subcapa_de_rewall_sin_proveedor_no_basta_para_ser_de_rewall() {
    // Lo de ReWALL se reconoce solo por su proveedor: lo ajeno no se toca sin permiso.
    let snap = snapshot(
        vec![],
        vec![sublayer(REWALL_SUBLAYER, "ReWALL", 0xFFFF, None)],
        vec![filter(700, "x", ActionType::Block, REWALL_SUBLAYER, None)],
    );
    let (d, owner) = owner_of(&snap, &FakeProbe::default());
    assert_eq!(owner.category, OwnerCategory::ThirdParty);
    assert_ne!(d.case, Some(Case::Rewall));
}

#[test]
fn los_filtros_de_los_tests_de_rewall_no_son_reglas_de_rewall() {
    let snap = snapshot(
        vec![provider(TEST_PROVIDER, "ReWALL tests", None)],
        vec![sublayer(
            TEST_SUBLAYER,
            "tests",
            0x1000,
            Some(TEST_PROVIDER),
        )],
        vec![filter(
            700,
            "bloqueo de prueba",
            ActionType::Block,
            TEST_SUBLAYER,
            Some(TEST_PROVIDER),
        )],
    );
    let probe = FakeProbe::default();
    let (d, owner) = owner_of(&snap, &probe);
    assert_eq!(owner.category, OwnerCategory::RewallTests);
    assert_eq!(owner.evidence, vec![Evidence::TestObjects]);
    assert_eq!(owner.state, InstallState::Installed);
    // Ni "cambiar la regla de ReWALL" ni borrarlo como basura.
    assert_ne!(d.case, Some(Case::Rewall));
    assert_ne!(d.case, Some(Case::Orphan));
    // No pregunta nada al sistema.
    assert_eq!(probe.uninstall_reads.get(), 0);
    assert_eq!(probe.file_checks.get(), 0);
    assert!(flat_text(&d).contains("de los tests de ReWALL: es de una prueba en curso"));
}

#[test]
fn la_clase_de_programa_sale_del_nombre_y_la_descripcion() {
    let cases = [
        ("Acme", "Acme VPN kill switch", ProductKind::Vpn, "vpn"),
        // Una VPN que habla de "firewall" sigue siendo una VPN.
        (
            "Acme",
            "Firewall rules for the WireGuard tunnel",
            ProductKind::Vpn,
            "wireguard",
        ),
        (
            "Contoso",
            "Contoso Anti-Virus network shield",
            ProductKind::Antivirus,
            "antivirus",
        ),
        ("Fabrikam Firewall", "", ProductKind::Firewall, "firewall"),
    ];
    for (name, description, kind, word) in cases {
        let (_, owner) = owner_of(
            &blocked_by(OTHER_PROVIDER, name, description),
            &FakeProbe::default(),
        );
        assert_eq!(owner.category, OwnerCategory::ThirdParty, "{name}");
        assert_eq!(owner.kind, Some(kind), "{name}: {description}");
        assert_eq!(
            owner.identified_by,
            CategorySource::Keyword { word: word.into() },
            "{name}: {description}"
        );
    }
    // "OtroWall" no dice nada: no basta con acabar en "wall".
    let (d, owner) = owner_of(
        &blocked_by(OTHER_PROVIDER, "OtroWall", "Proveedor OtroWall"),
        &FakeProbe::default(),
    );
    assert_eq!(owner.kind, Some(ProductKind::Unknown));
    assert_eq!(owner.identified_by, CategorySource::Unknown);
    assert!(flat_text(&d).contains("del programa OtroWall"));
    // En el texto, la clase de programa.
    let (d, _) = owner_of(
        &blocked_by(OTHER_PROVIDER, "Acme", "Acme VPN"),
        &FakeProbe::default(),
    );
    assert!(flat_text(&d).contains("del programa de VPN Acme, del que no se sabe"));
}

#[test]
fn un_componente_de_windows_de_la_tabla_da_su_nombre_legible() {
    let snap = snapshot(
        vec![provider(
            wk::FWPM_PROVIDER_TCP_TEMPLATES,
            "Microsoft Corporation",
            None,
        )],
        vec![sublayer(
            wk::FWPM_SUBLAYER_TCP_TEMPLATES,
            "Subnivel de plantillas TCP",
            0x2200,
            None,
        )],
        vec![filter(
            700,
            "Plantilla",
            ActionType::Block,
            wk::FWPM_SUBLAYER_TCP_TEMPLATES,
            Some(wk::FWPM_PROVIDER_TCP_TEMPLATES),
        )],
    );
    let probe = FakeProbe::default();
    let (d, owner) = owner_of(&snap, &probe);
    assert_eq!(owner.category, OwnerCategory::Windows);
    assert_eq!(owner.name.text(Lang::Es), "Plantillas TCP de Windows");
    assert_eq!(owner.evidence, vec![Evidence::BuiltIn]);
    assert_eq!(owner.state, InstallState::Installed);
    // Lo de Windows es parte del sistema: no se buscan programas ni desinstalaciones.
    assert_eq!(probe.uninstall_reads.get(), 0);
    assert!(flat_text(&d).contains("de un componente de Windows (Plantillas TCP de Windows)"));
}

#[test]
fn el_firewall_de_windows_sale_de_la_tabla() {
    let snap = snapshot(
        vec![],
        vec![],
        vec![filter(
            700,
            "Regla",
            ActionType::Block,
            wk::FWPM_SUBLAYER_MPSSVC_WF,
            Some(wk::FWPM_PROVIDER_MPSSVC_WF),
        )],
    );
    let (_, owner) = owner_of(&snap, &FakeProbe::default().with_service("mpssvc", true));
    assert_eq!(owner.category, OwnerCategory::WindowsFirewall);
    assert_eq!(owner.name.text(Lang::Es), "Firewall de Windows");
    assert_eq!(
        owner.identified_by,
        CategorySource::Table {
            key: Key::Guid(wk::FWPM_PROVIDER_MPSSVC_WF)
        }
    );
    assert_eq!(owner.state, InstallState::Installed);
}

#[test]
fn un_proveedor_ajeno_en_una_subcapa_del_firewall_de_windows_es_ajeno() {
    // Responde el proveedor del filtro, no la subcapa en la que está: cambiar una regla del
    // Firewall de Windows no lo quitaría.
    let snap = snapshot(
        vec![provider(OTHER_PROVIDER, "OtroWall", Some("otrowallsvc"))],
        vec![],
        vec![filter(
            700,
            "Intruso",
            ActionType::Block,
            wk::FWPM_SUBLAYER_MPSSVC_WF,
            Some(OTHER_PROVIDER),
        )],
    );
    let probe = FakeProbe::default().with_service("otrowallsvc", true);
    let (d, owner) = owner_of(&snap, &probe);
    assert_eq!(owner.category, OwnerCategory::ThirdParty);
    assert_eq!(owner.name.text(Lang::Es), "OtroWall");
    assert_ne!(d.case, Some(Case::WindowsFirewall));
}

// ---------------------------------------------------------------------------------------------
// "Programas instalados"
// ---------------------------------------------------------------------------------------------

#[test]
fn una_entrada_con_su_nombre_dice_que_sigue_instalado_aunque_falte_su_carpeta() {
    // ViejoWall: sin servicio y sin su programa ni su carpeta, pero sigue en "Programas
    // instalados". Cualquier prueba de que está gana: no se ofrece borrar nada.
    let probe = FakeProbe {
        uninstall: vec![
            entry("Otra cosa", Some("Contoso")),
            entry("ViejoWall 2.1", Some("Viejo Software")),
        ],
        ..FakeProbe::with_files(&[JAVA_DOS])
    };
    let d = explain_event(&orphan_snapshot(), &drop_event(600), &probe);
    let owner = d.owner.as_ref().unwrap();
    assert_eq!(owner.state, InstallState::Installed);
    assert!(owner.evidence.contains(&Evidence::UninstallEntry {
        display_name: "ViejoWall 2.1".into(),
        publisher: Some("Viejo Software".into()),
        version: Some("1.0".into()),
        matched_by: UninstallMatch::Name,
    }));
    assert_ne!(d.case, Some(Case::Orphan));
    assert!(
        !d.actions
            .iter()
            .any(|a| matches!(a, Action::DeleteProviderObjects { .. }))
    );
    assert!(flat_text(&d).contains("aparece entre los programas instalados como «ViejoWall 2.1»"));
}

#[test]
fn una_entrada_de_su_editor_tambien_cuenta() {
    let probe = FakeProbe {
        uninstall: vec![entry("Suite de red", Some("OtroWall Inc."))],
        ..FakeProbe::default()
    };
    let (_, owner) = owner_of(&blocked_by(OTHER_PROVIDER, "OtroWall", ""), &probe);
    assert_eq!(owner.state, InstallState::Installed);
    assert!(owner.evidence.iter().any(|e| matches!(
        e,
        Evidence::UninstallEntry {
            matched_by: UninstallMatch::Publisher,
            ..
        }
    )));
}

#[test]
fn los_nombres_de_la_tabla_casan_con_la_entrada_de_desinstalacion() {
    // El proveedor de amwall se llama de otra forma, pero la tabla sabe que su entrada se
    // llama "amwall".
    let probe = FakeProbe {
        uninstall: vec![entry("amwall 0.3.0", None)],
        ..FakeProbe::default()
    };
    let (_, owner) = owner_of(&blocked_by(AMWALL_PROVIDER, "xyz", ""), &probe);
    assert_eq!(owner.state, InstallState::Installed);
    assert!(owner.evidence.iter().any(|e| matches!(
        e,
        Evidence::UninstallEntry {
            matched_by: UninstallMatch::Known,
            ..
        }
    )));
}

#[test]
fn si_no_se_puede_leer_la_lista_de_programas_se_dice_y_no_cambia_lo_demas() {
    let probe = FakeProbe {
        uninstall_fail: true,
        ..FakeProbe::with_files(&[JAVA_DOS])
    };
    let d = explain_event(&orphan_snapshot(), &drop_event(600), &probe);
    let owner = d.owner.as_ref().unwrap();
    // Sin servicio y sin su programa ni su carpeta: sigue siendo "no instalado".
    assert_eq!(owner.state, InstallState::NotInstalled);
    assert!(owner.evidence.iter().any(
        |e| matches!(e, Evidence::UninstallUnchecked { error } if error.text(Lang::Es).contains("acceso denegado"))
    ));
    assert!(flat_text(&d).contains("no se pudo consultar la lista de programas instalados"));
}

#[test]
fn las_entradas_que_se_citan_tienen_limite_y_la_lista_se_lee_una_vez() {
    let probe = FakeProbe {
        uninstall: (0..20)
            .map(|i| entry(&format!("OtroWall {i}"), None))
            .collect(),
        ..FakeProbe::default()
    };
    let (_, owner) = owner_of(&blocked_by(OTHER_PROVIDER, "OtroWall", ""), &probe);
    let cited = owner
        .evidence
        .iter()
        .filter(|e| matches!(e, Evidence::UninstallEntry { .. }))
        .count();
    assert_eq!(cited, MAX_UNINSTALL_MATCHES);
    assert_eq!(probe.uninstall_reads.get(), 1);
}

#[test]
fn los_textos_del_registro_se_citan_limpios_y_cortos() {
    // El registro lo puede escribir cualquier instalador: sin saltos de línea ni textos
    // enormes en el diagnóstico.
    let long = format!("OtroWall\r\n{}", "x".repeat(5000));
    let probe = FakeProbe {
        uninstall: vec![entry(&long, Some("Editor\u{7}"))],
        ..FakeProbe::default()
    };
    let (d, owner) = owner_of(&blocked_by(OTHER_PROVIDER, "OtroWall", ""), &probe);
    let Some(Evidence::UninstallEntry {
        display_name,
        publisher,
        ..
    }) = owner
        .evidence
        .iter()
        .find(|e| matches!(e, Evidence::UninstallEntry { .. }))
    else {
        panic!("sin entrada: {:?}", owner.evidence);
    };
    assert!(
        !display_name.chars().any(char::is_control),
        "{display_name:?}"
    );
    assert!(display_name.chars().count() <= 120);
    assert!(display_name.ends_with('…'));
    assert_eq!(publisher.as_deref(), Some("Editor"));
    for line in render_text(&d, Lang::Es).lines() {
        assert!(!line.chars().any(char::is_control), "{line:?}");
    }
}

#[test]
fn sin_nombre_que_comparar_no_se_lee_la_lista_de_programas() {
    // Un proveedor de nombre corto, que no está en la tabla.
    let probe = FakeProbe::default();
    let (_, owner) = owner_of(&blocked_by(OTHER_PROVIDER, "X", ""), &probe);
    assert_eq!(probe.uninstall_reads.get(), 0);
    assert_eq!(owner.evidence, vec![Evidence::NoServiceDeclared]);
    assert_eq!(owner.state, InstallState::Unknown);
}

// ---------------------------------------------------------------------------------------------
// Pistas de la tabla: dónde se instala su programa
// ---------------------------------------------------------------------------------------------

#[test]
fn amwall_con_su_programa_en_program_files_sigue_instalado() {
    let (d, owner) = owner_of(&amwall(), &FakeProbe::with_files(&[AMWALL_EXE]));
    assert_eq!(owner.state, InstallState::Installed);
    assert!(owner.evidence.contains(&Evidence::KnownProgram {
        path: AMWALL_EXE.into(),
        exists: Some(true),
        folder: Some(r"C:\Program Files\amwall".into()),
        folder_exists: Some(true),
        error: None,
    }));
    // ReWALL (0xFFFF) pesa más: caso B, no basura.
    assert_eq!(d.case, Some(Case::ForeignBelow));
    assert!(flat_text(&d).contains(&format!("su programa sigue en {AMWALL_EXE}")));
}

#[test]
fn amwall_sin_servicio_sin_programa_ni_carpeta_no_esta_instalado() {
    // Sin condiciones con su ruta: solo la pista de la tabla.
    let (d, owner) = owner_of(&amwall(), &FakeProbe::default());
    assert_eq!(
        owner.evidence,
        vec![
            Evidence::NoServiceDeclared,
            Evidence::NoUninstallEntry,
            Evidence::KnownProgram {
                path: AMWALL_EXE.into(),
                exists: Some(false),
                folder: Some(r"C:\Program Files\amwall".into()),
                folder_exists: Some(false),
                error: None,
            },
        ]
    );
    assert_eq!(owner.state, InstallState::NotInstalled);
    assert_eq!(d.case, Some(Case::Orphan));
    assert!(flat_text(&d).contains(
        "del cortafuegos amwall, que NO está instalado (no tiene servicio, no aparece entre los \
         programas instalados y su carpeta ya no existe): es un resto que dejó al desinstalarse."
    ));
}

#[test]
fn amwall_sin_programa_pero_con_su_carpeta_probablemente_no_esta_instalado() {
    let probe = FakeProbe::with_files(&[r"C:\Program Files\amwall\amwall.toml"]);
    let (d, owner) = owner_of(&amwall(), &probe);
    assert_eq!(owner.state, InstallState::ProbablyNotInstalled);
    assert_eq!(d.case, Some(Case::Orphan));
    assert!(flat_text(&d).contains("su programa ya no está, aunque su carpeta sigue"));
}

#[test]
fn si_no_se_sabe_donde_esta_program_files_no_se_sabe() {
    let probe = FakeProbe {
        folders_fail: true,
        ..FakeProbe::default()
    };
    let (d, owner) = owner_of(&amwall(), &probe);
    assert!(owner.evidence.contains(&Evidence::KnownProgram {
        path: r"%ProgramFiles%\amwall\amwall.exe".into(),
        exists: None,
        folder: None,
        folder_exists: None,
        error: Some(ProbeError {
            what: ProbeSubject::AnyFolder,
            reason: denied()
        }),
    }));
    assert_eq!(owner.state, InstallState::Unknown);
    assert_ne!(d.case, Some(Case::Orphan));
}

#[test]
fn la_ruta_de_la_tabla_no_se_comprueba_dos_veces() {
    // El «Allow amwall.exe» de sus filtros ya lleva la ruta de la tabla: no se repite.
    let mut snap_filters = vec![filter(
        700,
        "amwall default-catch-all",
        ActionType::Block,
        AMWALL_SUBLAYER,
        Some(AMWALL_PROVIDER),
    )];
    let mut allow = filter(
        701,
        "Allow amwall.exe",
        ActionType::Permit,
        AMWALL_SUBLAYER,
        Some(AMWALL_PROVIDER),
    );
    allow.conditions = vec![app_id(
        r"\device\harddiskvolume2\program files\amwall\amwall.exe",
    )];
    snap_filters.push(allow);
    let snap = snapshot(
        vec![provider(AMWALL_PROVIDER, "amwall", None)],
        vec![sublayer(
            AMWALL_SUBLAYER,
            "amwall sublayer",
            0xFFFE,
            Some(AMWALL_PROVIDER),
        )],
        snap_filters,
    );
    let probe = FakeProbe::default();
    let (_, owner) = owner_of(&snap, &probe);
    assert!(
        !owner
            .evidence
            .iter()
            .any(|e| matches!(e, Evidence::KnownProgram { .. })),
        "{:?}",
        owner.evidence
    );
    // Un archivo y una carpeta, una sola vez.
    assert_eq!(probe.file_checks.get(), 2);
    assert_eq!(owner.state, InstallState::NotInstalled);
}

// ---------------------------------------------------------------------------------------------
// Un programa propio sin comprobar (prompt 09b)
// ---------------------------------------------------------------------------------------------

/// simplewall portable o instalado con Scoop: su proveedor sin servicio, su subcapa, un bloqueo
/// y su «Allow simplewall.exe» con la ruta donde está de verdad, fuera de `Program Files`.
fn simplewall_portable(nt_path: &str) -> WfpSnapshot {
    let block = filter(
        700,
        "bloqueo",
        ActionType::Block,
        SIMPLEWALL_SUBLAYER,
        Some(SIMPLEWALL_PROVIDER),
    );
    let mut allow = filter(
        701,
        "Allow simplewall.exe",
        ActionType::Permit,
        SIMPLEWALL_SUBLAYER,
        Some(SIMPLEWALL_PROVIDER),
    );
    allow.conditions = vec![app_id(nt_path)];
    snapshot(
        vec![provider(SIMPLEWALL_PROVIDER, "simplewall", None)],
        vec![sublayer(
            SIMPLEWALL_SUBLAYER,
            "simplewall",
            0x1000,
            Some(SIMPLEWALL_PROVIDER),
        )],
        vec![block, allow],
    )
}

#[test]
fn simplewall_portable_con_su_programa_sin_comprobar_no_se_sabe() {
    // No declara servicio, no aparece en "Programas instalados" y falta su carpeta de la tabla
    // (`Program Files\simplewall`), pero sus filtros dicen dónde está su programa y no se puede
    // comprobar: su volumen no tiene letra o la ruta NT no se puede traducir. La carpeta de la
    // tabla es solo donde se instala por defecto: que falte no prueba nada mientras su programa
    // pueda seguir donde dicen sus filtros. Sin pruebas no hay un "no" ("Riesgos" de PLANS.md),
    // y lo que quizá sigue instalado no se ofrece borrar (SKILLS.md, "Desbloquear").
    let cases = [
        (
            r"\device\harddiskvolume5\herramientas\simplewall\simplewall.exe",
            FakeProbe::default(),
        ),
        (
            r"\device\harddiskvolume2\users\usuario\scoop\apps\simplewall\current\simplewall.exe",
            FakeProbe {
                paths_fail: true,
                ..FakeProbe::default()
            },
        ),
    ];
    for (nt_path, probe) in cases {
        let (d, owner) = owner_of(&simplewall_portable(nt_path), &probe);
        assert_eq!(owner.name.text(Lang::Es), "simplewall");
        // Las pruebas siguen ahí, se muestran todas: lo que cambia es lo que se concluye.
        assert!(
            owner.evidence.iter().any(|e| matches!(
                e,
                Evidence::Program { nt_path: p, exists: None, .. } if p == nt_path
            )),
            "{nt_path}: {:?}",
            owner.evidence
        );
        assert!(owner.evidence.contains(&Evidence::KnownProgram {
            path: r"C:\Program Files\simplewall\simplewall.exe".into(),
            exists: Some(false),
            folder: Some(r"C:\Program Files\simplewall".into()),
            folder_exists: Some(false),
            error: None,
        }));
        assert_eq!(
            owner.state,
            InstallState::Unknown,
            "{nt_path}: {:?}",
            owner.evidence
        );
        assert_ne!(d.case, Some(Case::Orphan), "{nt_path}");
        assert!(
            !d.actions.iter().any(|a| matches!(
                a,
                Action::DeleteProviderObjects { .. } | Action::DeleteFilter { .. }
            )),
            "{nt_path}: {:?}",
            d.actions
        );
        let text = flat_text(&d);
        assert!(!text.contains("NO está instalado"), "{text}");
        assert!(text.contains("no se pudo comprobar su programa"), "{text}");
    }
}

// ---------------------------------------------------------------------------------------------
// Las reglas de la decisión, prueba a prueba
// ---------------------------------------------------------------------------------------------

fn service(state: ServiceState) -> Evidence {
    Evidence::Service {
        name: "svc".into(),
        state,
    }
}

const RUNNING: ServiceState = ServiceState::Present {
    start_type: StartType::Automatic,
    running: true,
};

fn program(exists: Option<bool>, folder_exists: Option<bool>) -> Evidence {
    Evidence::Program {
        nt_path: r"\device\harddiskvolume2\p\p.exe".into(),
        path: Some(r"C:\p\p.exe".into()),
        exists,
        folder: Some(r"C:\p".into()),
        folder_exists,
        error: None,
    }
}

fn known_program(exists: Option<bool>, folder_exists: Option<bool>) -> Evidence {
    Evidence::KnownProgram {
        path: r"C:\Program Files\p\p.exe".into(),
        exists,
        folder: Some(r"C:\Program Files\p".into()),
        folder_exists,
        error: None,
    }
}

fn known_service(state: Option<ServiceState>) -> Evidence {
    Evidence::KnownService {
        name: "psvc".into(),
        state,
        error: state.is_none().then(denied_error),
    }
}

fn uninstall_entry() -> Evidence {
    Evidence::UninstallEntry {
        display_name: "P".into(),
        publisher: None,
        version: None,
        matched_by: UninstallMatch::Name,
    }
}

fn unchecked_service() -> Evidence {
    Evidence::ServiceUnchecked {
        name: "svc".into(),
        error: denied_error(),
    }
}

#[test]
fn decision_cualquier_prueba_de_que_esta_gana() {
    use InstallState::Installed;
    let missing_everything = [
        service(ServiceState::Missing),
        program(Some(false), Some(false)),
        known_program(Some(false), Some(false)),
        known_service(Some(ServiceState::Missing)),
        Evidence::NoUninstallEntry,
    ];
    for present in [
        service(RUNNING),
        program(Some(true), Some(true)),
        known_program(Some(true), None),
        known_service(Some(RUNNING)),
        uninstall_entry(),
        Evidence::BuiltIn,
    ] {
        let mut evidence = missing_everything.to_vec();
        evidence.push(present.clone());
        assert_eq!(decide(&evidence), Installed, "{present:?}");
    }
    // Un servicio deshabilitado o parado sigue estando instalado.
    assert_eq!(
        decide(&[service(ServiceState::Present {
            start_type: StartType::Disabled,
            running: false
        })]),
        Installed
    );
}

#[test]
fn decision_no_instalado() {
    use InstallState::NotInstalled;
    // Su servicio ya no existe.
    assert_eq!(decide(&[service(ServiceState::Missing)]), NotInstalled);
    assert_eq!(
        decide(&[service(ServiceState::Missing), Evidence::NoUninstallEntry]),
        NotInstalled
    );
    // Sin servicio, y ni su programa ni su carpeta: de sus filtros o de la tabla.
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(Some(false), Some(false))
        ]),
        NotInstalled
    );
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            known_program(Some(false), Some(false))
        ]),
        NotInstalled
    );
    // No poder leer "Programas instalados" no cambia eso.
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(Some(false), Some(false)),
            Evidence::UninstallUnchecked {
                error: denied_error()
            }
        ]),
        NotInstalled
    );
}

#[test]
fn decision_probablemente_no_instalado() {
    use InstallState::ProbablyNotInstalled;
    // Su programa no está, pero su carpeta sigue o no se sabe.
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(Some(false), Some(true))
        ]),
        ProbablyNotInstalled
    );
    assert_eq!(
        decide(&[Evidence::NoServiceDeclared, program(Some(false), None)]),
        ProbablyNotInstalled
    );
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            known_program(Some(false), Some(true))
        ]),
        ProbablyNotInstalled
    );
    // Ni programa ni carpeta, pero no se pudo comprobar su servicio.
    assert_eq!(
        decide(&[unchecked_service(), program(Some(false), Some(false))]),
        ProbablyNotInstalled
    );
    // El servicio que la tabla asocia al producto no existe.
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            known_service(Some(ServiceState::Missing))
        ]),
        ProbablyNotInstalled
    );
}

#[test]
fn decision_no_se_sabe() {
    use InstallState::Unknown;
    assert_eq!(decide(&[]), Unknown);
    // No aparecer en "Programas instalados" no prueba nada por sí solo.
    assert_eq!(
        decide(&[Evidence::NoServiceDeclared, Evidence::NoUninstallEntry]),
        Unknown
    );
    assert_eq!(decide(&[unchecked_service()]), Unknown);
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(None, None),
            known_program(None, None),
            known_service(None),
            Evidence::UninstallUnchecked {
                error: denied_error()
            },
        ]),
        Unknown
    );
}

#[test]
fn decision_un_programa_propio_sin_comprobar() {
    use InstallState::{Installed, NotInstalled, ProbablyNotInstalled, Unknown};
    // Sus filtros dicen dónde está su programa y no se pudo comprobar: la ausencia en la
    // ubicación de la tabla (donde se instala por defecto) no cuenta, ni fuerte ni débil.
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(None, None),
            known_program(Some(false), Some(false)),
        ]),
        Unknown
    );
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(None, None),
            known_program(Some(false), Some(true)),
        ]),
        Unknown
    );
    // Impide "no instalado", como un servicio sin comprobar: otro programa suyo que no está,
    // ni él ni su carpeta, solo llega a "probablemente".
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(None, None),
            program(Some(false), Some(false)),
        ]),
        ProbablyNotInstalled
    );
    // Cualquier prueba de que está sigue ganando, también la de la tabla.
    assert_eq!(
        decide(&[
            Evidence::NoServiceDeclared,
            program(None, None),
            known_program(Some(true), Some(true)),
        ]),
        Installed
    );
    // Tampoco basta con que ya no exista el servicio que declaró (I13, W2; F-bce9c59602): el
    // programa puede seguir ahí, con el servicio renombrado. Sin otra prueba, no se sabe.
    let missing = service(ServiceState::Missing);
    let more = Evidence::MoreProgramsUnchecked { checked: 3 };
    for unchecked in [program(None, None), more] {
        assert_eq!(decide(&[missing.clone(), unchecked.clone()]), Unknown);
        // Con otra ausencia comprobada, solo "probablemente".
        assert_eq!(
            decide(&[
                missing.clone(),
                unchecked,
                program(Some(false), Some(false))
            ]),
            ProbablyNotInstalled
        );
    }
    // Con todos sus programas comprobados, el servicio que no existe sigue bastando.
    assert_eq!(
        decide(&[missing, program(Some(false), Some(true))]),
        NotInstalled
    );
}

#[test]
fn cada_prueba_tiene_su_frase() {
    // Todas las pruebas, salvo las que ya dice la categoría, se muestran en el texto.
    let evidence = [
        (Evidence::NoServiceDeclared, "no tiene servicio"),
        (
            service(ServiceState::Missing),
            "su servicio «svc» ya no existe",
        ),
        (service(RUNNING), "su servicio «svc» está en marcha"),
        (
            unchecked_service(),
            "no se pudo comprobar su servicio «svc»",
        ),
        (
            known_service(Some(ServiceState::Missing)),
            "no existe su servicio «psvc»",
        ),
        (
            known_service(Some(RUNNING)),
            "su servicio «psvc» está en marcha",
        ),
        (
            known_service(None),
            "no se pudo comprobar su servicio «psvc»",
        ),
        (program(Some(false), Some(false)), "su carpeta ya no existe"),
        (
            known_program(Some(true), Some(true)),
            r"su programa sigue en C:\Program Files\p\p.exe",
        ),
        (
            known_program(Some(false), Some(true)),
            "su programa ya no está, aunque su carpeta sigue",
        ),
        (
            known_program(None, None),
            "no se pudo comprobar su programa",
        ),
        (
            uninstall_entry(),
            "aparece entre los programas instalados como «P»",
        ),
        (
            Evidence::NoUninstallEntry,
            "no aparece entre los programas instalados",
        ),
        (
            Evidence::UninstallUnchecked {
                error: denied_error(),
            },
            "no se pudo consultar la lista de programas instalados",
        ),
    ];
    for (e, phrase) in evidence {
        assert_eq!(
            crate::texts::owner::evidence_phrase(Lang::Es, &e).as_deref(),
            Some(phrase),
            "{e:?}"
        );
    }
    for e in [
        Evidence::OwnProvider,
        Evidence::BuiltIn,
        Evidence::TestObjects,
    ] {
        assert_eq!(crate::texts::owner::evidence_phrase(Lang::Es, &e), None);
    }
}

#[test]
fn el_dueno_completo_va_en_el_json_y_vuelve() {
    let (d, _) = owner_of(&amwall(), &FakeProbe::default());
    let json = render_json(&d, Lang::Es).unwrap();
    assert!(json.contains(r#""kind": "firewall""#), "{json}");
    assert!(json.contains(r#""source": "table""#), "{json}");
    assert!(json.contains(r#""kind": "known_program""#), "{json}");
    assert_eq!(round_trip(&d), d);
}

// ---------------------------------------------------------------------------------------------
// Proveedores de Windows cuyo GUID cambia en cada arranque (prompt 14)
// ---------------------------------------------------------------------------------------------

/// La subcapa de Windows «Edge traversal Teredo Authorization Sublayer» (peso 8), de GUID fijo.
const EDGE_SUBLAYER: Guid = Guid::from_u128(0x7b6b11f6_cbb5_433c_ae06_6a4f0076e49e);
/// El GUID que tenía su proveedor en este PC el 2026-12-20 (prompt 14): no está en la tabla.
const EDGE_PROVIDER_TODAY: Guid = Guid::from_u128(0x0170acd2_82c8_4e2d_8fa0_0f14dd2fc348);
const EDGE_NAME: &str = "Microsoft Corporation";
const EDGE_DESCRIPTION: &str =
    "Microsoft Windows edge traversal socket option authorization provider";

/// El proveedor de edge traversal tal como sale en `netsh wfp show state` (sin servicio y con
/// su bloqueo «Teredo socket option opt out block filter», filtro 700, en `filter_sublayer`).
/// Con `own_sublayer`, además es el proveedor de una subcapa suya.
fn edge_traversal(
    description: &str,
    service: Option<&str>,
    filter_sublayer: Guid,
    own_sublayer: bool,
) -> WfpSnapshot {
    let mut p = provider(EDGE_PROVIDER_TODAY, EDGE_NAME, service);
    p.description = description.into();
    let mut sublayers = vec![sublayer(
        EDGE_SUBLAYER,
        "Edge traversal Teredo Authorization Sublayer",
        8,
        None,
    )];
    if own_sublayer || filter_sublayer == OTHER_SUBLAYER {
        sublayers.push(sublayer(
            OTHER_SUBLAYER,
            "sublayer",
            0x1000,
            own_sublayer.then_some(EDGE_PROVIDER_TODAY),
        ));
    }
    let mut f = filter(
        700,
        "Teredo socket option opt out block filter",
        ActionType::Block,
        filter_sublayer,
        Some(EDGE_PROVIDER_TODAY),
    );
    f.flags = Flags::default();
    snapshot(vec![p], sublayers, vec![f])
}

/// "Programas instalados" con programas de Microsoft que nada tienen que ver: el editor
/// coincide con el nombre del proveedor («Microsoft Corporation»).
fn microsoft_programs() -> FakeProbe {
    FakeProbe {
        uninstall: vec![
            entry(
                "Microsoft Visual C++ 2013 x64 Additional Runtime - 12.0.40664",
                Some("Microsoft Corporation"),
            ),
            entry(
                "Microsoft .NET Host - 8.0.30 (x64)",
                Some("Microsoft Corporation"),
            ),
        ],
        ..FakeProbe::default()
    }
}

/// `SKILLS.md`, "Tabla de proveedores conocidos": el GUID de este proveedor de Windows cambia
/// entre arranques (`18fd6e34…` en el fixture, `301856d8…` el 2026-12-19 y `0170acd2…` el
/// 2026-12-20). Con uno que no está en la tabla, sigue siendo de Windows: lo dicen su nombre y
/// su descripción exactos, que no declare servicio ni tenga subcapas propias y que todos sus
/// filtros estén en su subcapa de Windows. No se buscan pruebas en "Programas instalados" (allí
/// cualquier programa de Microsoft se le parece por el editor), no se ofrece borrarlo y
/// `rewall status` no lo cuenta entre los proveedores de otros programas.
#[test]
fn el_proveedor_de_edge_traversal_es_de_windows_aunque_cambie_su_guid() {
    assert!(
        crate::known_provider(EDGE_PROVIDER_TODAY).is_none(),
        "el GUID de hoy no está en la tabla: es lo que se prueba"
    );
    let snap = edge_traversal(EDGE_DESCRIPTION, None, EDGE_SUBLAYER, false);
    let probe = microsoft_programs();
    let (d, owner) = owner_of(&snap, &probe);
    assert_eq!(owner.category, OwnerCategory::Windows);
    assert_eq!(
        owner.name.text(Lang::Es),
        "Autorización de cruce seguro del perímetro de Windows"
    );
    assert_eq!(owner.state, InstallState::Installed);
    assert_eq!(owner.evidence, vec![Evidence::BuiltIn]);
    assert_eq!(
        probe.uninstall_reads.get(),
        0,
        "no mira Programas instalados"
    );
    assert_ne!(d.case, Some(Case::Orphan));
    assert!(
        !d.actions.iter().any(|a| matches!(
            a,
            Action::DeleteProviderObjects { .. } | Action::DeleteFilter { .. }
        )),
        "no se ofrece borrar un componente de Windows: {:?}",
        d.actions
    );
    let text = flat_text(&d);
    assert!(!text.contains("Visual C++"), "{text}");
    assert!(
        text.contains("Autorización de cruce seguro del perímetro de Windows"),
        "{text}"
    );

    let report = crate::status_report(&snap, &microsoft_programs(), crate::StateSource::Live);
    let row = report
        .providers
        .iter()
        .find(|p| p.key == Key::Guid(EDGE_PROVIDER_TODAY))
        .expect("el proveedor sale en status");
    assert_eq!(row.owner.category, OwnerCategory::Windows);
    assert!(!row.orphan);
}

/// La regla no se deja engañar: el nombre y la descripción de Windows no bastan si algo no
/// cuadra con el proveedor de verdad. Entonces es de otro programa, como cualquier otro.
#[test]
fn copiar_la_descripcion_de_edge_traversal_no_basta_para_ser_de_windows() {
    let cases = [
        (
            "con un filtro fuera de su subcapa de Windows",
            edge_traversal(EDGE_DESCRIPTION, None, OTHER_SUBLAYER, false),
        ),
        (
            "con un servicio",
            edge_traversal(EDGE_DESCRIPTION, Some("AcmeSvc"), EDGE_SUBLAYER, false),
        ),
        (
            "con una subcapa propia",
            edge_traversal(EDGE_DESCRIPTION, None, EDGE_SUBLAYER, true),
        ),
        (
            "con otra descripción en la subcapa de Windows",
            edge_traversal("Acme edge traversal helper", None, EDGE_SUBLAYER, false),
        ),
    ];
    for (what, snap) in cases {
        let (_, owner) = owner_of(&snap, &FakeProbe::default().with_service("AcmeSvc", true));
        assert_eq!(owner.category, OwnerCategory::ThirdParty, "{what}");
    }
}
