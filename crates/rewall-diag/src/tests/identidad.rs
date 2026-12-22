//! Tests de la identidad del programa (prompt 10, R03): nombre legible, editor y firma. Lo que
//! esperan sale de `PLANS.md` (R03 y el ejemplo de "Salida": `Java(TM) Platform SE binary ·
//! Oracle America, Inc. (firmado)`) y del prompt 10 (el nombre legible sale de la descripción,
//! si no del producto y si no del ejecutable; si el archivo ya no existe, se dice; si no se
//! puede comprobar, "no se sabe"), no del código.

use rewall_model::{SignatureReason, WindowsCode, WindowsError};

use super::*;
use crate::IdentityStatus;

fn java_identity(version: Option<VersionInfo>, signature: Signature) -> ProgramIdentity {
    ProgramIdentity { version, signature }
}

/// Lo que dice Windows de una firma.
fn windows_reason(message: &str) -> SignatureReason {
    SignatureReason::Windows(WindowsError {
        code: WindowsCode::Unquoted,
        message: message.into(),
    })
}

fn oracle_version() -> VersionInfo {
    VersionInfo {
        description: Some("Java(TM) Platform SE binary".into()),
        product: Some("Java(TM) Platform SE 21.0.5".into()),
        company: Some("Oracle Corporation".into()),
        version: Some("21.0.5.0".into()),
    }
}

fn signed_by(signer: &str) -> Signature {
    Signature::Valid {
        signer: Some(signer.into()),
        source: SignatureSource::Embedded,
    }
}

/// El descarte de `java.exe` por un cortafuegos ajeno, en un sistema donde `java.exe` existe y
/// tiene esta identidad.
fn diagnose_java(identity: ProgramIdentity) -> Diagnosis {
    let probe = FakeProbe {
        identities: vec![(JAVA_DOS, identity)],
        ..FakeProbe::with_files(&[JAVA_DOS])
    };
    explain_event(&foreign(0x8000, None), &drop_event(500), &probe)
}

#[test]
fn el_nombre_legible_sale_de_la_descripcion_y_el_texto_dice_editor_y_firmante() {
    let d = diagnose_java(java_identity(
        Some(oracle_version()),
        signed_by("Oracle America, Inc."),
    ));
    assert_eq!(
        d.program.name.as_deref(),
        Some("Java(TM) Platform SE binary")
    );
    assert_eq!(d.program.exe_name.as_deref(), Some("java.exe"));
    assert_eq!(d.program.path.as_deref(), Some(JAVA_DOS));
    assert!(matches!(d.program.identity, Some(IdentityStatus::Known(_))));
    let text = flat_text(&d);
    assert!(
        text.starts_with("Java(TM) Platform SE binary (java.exe) no tiene internet."),
        "{text}"
    );
    assert!(
        text.contains(
            r"Programa Java(TM) Platform SE binary · Oracle Corporation (firmado por Oracle America, Inc.) C:\Program Files\Java\jdk-21\bin\java.exe"
        ),
        "{text}"
    );
    check_text_width(&d);
}

#[test]
fn si_el_firmante_es_el_editor_basta_con_firmado() {
    let d = diagnose_java(java_identity(
        Some(oracle_version()),
        signed_by("oracle corporation"),
    ));
    assert!(
        flat_text(&d)
            .contains("Programa Java(TM) Platform SE binary · Oracle Corporation (firmado) C:"),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn sin_descripcion_el_nombre_es_el_producto() {
    let version = VersionInfo {
        description: Some("   ".into()),
        ..oracle_version()
    };
    let d = diagnose_java(java_identity(
        Some(version),
        signed_by("Oracle America, Inc."),
    ));
    assert_eq!(
        d.program.name.as_deref(),
        Some("Java(TM) Platform SE 21.0.5")
    );
    assert!(flat_text(&d).starts_with("Java(TM) Platform SE 21.0.5 (java.exe) no tiene internet."));
}

#[test]
fn sin_descripcion_ni_producto_el_nombre_es_el_ejecutable() {
    let version = VersionInfo {
        description: None,
        product: None,
        ..oracle_version()
    };
    let d = diagnose_java(java_identity(
        Some(version),
        Signature::Unsigned {
            catalog_checked: true,
        },
    ));
    assert_eq!(d.program.name.as_deref(), Some("java.exe"));
    let text = flat_text(&d);
    // Sin repetir el ejecutable en el titular.
    assert!(text.starts_with("java.exe no tiene internet."), "{text}");
    assert!(
        text.contains("Programa java.exe · Oracle Corporation (sin firma) C:"),
        "{text}"
    );
}

#[test]
fn sin_recurso_de_version_el_nombre_es_el_ejecutable() {
    let d = diagnose_java(java_identity(
        None,
        Signature::Unsigned {
            catalog_checked: true,
        },
    ));
    assert_eq!(d.program.name.as_deref(), Some("java.exe"));
    assert!(
        flat_text(&d).contains("Programa java.exe (sin firma) C:"),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn una_firma_que_no_es_valida_se_dice_con_su_motivo() {
    let d = diagnose_java(java_identity(
        Some(oracle_version()),
        Signature::Invalid {
            signer: Some("Oracle America, Inc.".into()),
            source: SignatureSource::Embedded,
            reason: windows_reason("el archivo se ha modificado"),
        },
    ));
    assert!(
        flat_text(&d).contains(
            "(firmado por Oracle America, Inc., pero la firma NO es válida: el archivo se ha \
             modificado)"
        ),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn sin_mirar_el_catalogo_solo_se_dice_sin_firma_incrustada() {
    let d = diagnose_java(java_identity(
        Some(oracle_version()),
        Signature::Unsigned {
            catalog_checked: false,
        },
    ));
    assert!(
        flat_text(&d).contains("(sin firma incrustada)"),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn la_firma_de_catalogo_cuenta_como_firmado() {
    let d = diagnose_java(java_identity(
        Some(VersionInfo {
            description: Some("Procesador de comandos de Windows".into()),
            company: Some("Microsoft Corporation".into()),
            ..VersionInfo::default()
        }),
        Signature::Valid {
            signer: Some("Microsoft Windows".into()),
            source: SignatureSource::Catalog,
        },
    ));
    assert!(
        flat_text(&d).contains(
            "Programa Procesador de comandos de Windows · Microsoft Corporation (firmado por \
             Microsoft Windows)"
        ),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn si_no_se_pudo_comprobar_la_firma_se_dice() {
    let d = diagnose_java(java_identity(
        Some(oracle_version()),
        Signature::Unknown {
            reason: windows_reason("acceso denegado"),
        },
    ));
    assert!(
        flat_text(&d).contains("(no se pudo comprobar su firma)"),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn si_el_archivo_ya_no_existe_se_dice() {
    // `java.exe` no está en el disco del sistema falso.
    let d = explain_event(
        &foreign(0x8000, None),
        &drop_event(500),
        &FakeProbe::with_files(&[]),
    );
    assert_eq!(d.program.identity, Some(IdentityStatus::Missing));
    assert_eq!(d.program.name.as_deref(), Some("java.exe"));
    let text = flat_text(&d);
    assert!(text.starts_with("java.exe no tiene internet."), "{text}");
    assert!(
        text.contains(
            r"Programa java.exe C:\program files\java\jdk-21\bin\java.exe El archivo ya no existe en esa ruta."
        ),
        "{text}"
    );
}

#[test]
fn si_no_se_puede_comprobar_la_identidad_no_se_sabe() {
    let probe = FakeProbe {
        identity_fail: true,
        ..FakeProbe::with_files(&[JAVA_DOS])
    };
    let d = explain_event(&foreign(0x8000, None), &drop_event(500), &probe);
    assert_eq!(
        d.program.identity,
        Some(IdentityStatus::Unknown { reason: denied() })
    );
    assert_eq!(d.program.name.as_deref(), Some("java.exe"));
    assert!(
        flat_text(&d).contains(
            r"Programa java.exe C:\Program Files\Java\jdk-21\bin\java.exe No se sabe quién lo hizo ni quién lo firma: acceso denegado."
        ),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn sin_ruta_normal_no_se_pregunta_la_identidad() {
    // Una ruta NT de un volumen sin letra de unidad: no hay archivo que mirar.
    let mut event = drop_event(500);
    event.app_id = Some(r"\device\harddiskvolume9\x\programa.exe".into());
    let probe = FakeProbe {
        identity_fail: true,
        ..FakeProbe::with_files(&[])
    };
    let d = explain_event(&foreign(0x8000, None), &event, &probe);
    assert_eq!(d.program.path, None);
    assert_eq!(d.program.identity, None);
    assert_eq!(d.program.name.as_deref(), Some("programa.exe"));
    assert!(
        !flat_text(&d).contains("No se sabe quién"),
        "{}",
        flat_text(&d)
    );
}

#[test]
fn la_identidad_va_en_el_json() {
    let d = diagnose_java(java_identity(
        Some(oracle_version()),
        signed_by("Oracle America, Inc."),
    ));
    let json = render_json(&d, Lang::Es).unwrap();
    assert_eq!(round_trip(&d), d);
    let value: serde_json::Value = serde_json::from_str(&json).unwrap();
    let identity = &value["program"]["identity"];
    assert_eq!(identity["state"], "known");
    assert_eq!(identity["version"]["company"], "Oracle Corporation");
    assert_eq!(identity["signature"]["state"], "valid");
    assert_eq!(identity["signature"]["source"], "embedded");
    assert_eq!(value["program"]["name"], "Java(TM) Platform SE binary");
}

#[test]
fn sin_evento_tambien_se_identifica_el_programa() {
    let probe = FakeProbe {
        identities: vec![(
            JAVA_DOS,
            java_identity(Some(oracle_version()), signed_by("Oracle America, Inc.")),
        )],
        ..FakeProbe::with_files(&[JAVA_DOS])
    };
    let d = explain_program(&foreign(0x8000, None), &Query::outbound_tcp(JAVA), &probe);
    assert_eq!(
        d.program.name.as_deref(),
        Some("Java(TM) Platform SE binary")
    );
    assert!(matches!(d.program.identity, Some(IdentityStatus::Known(_))));
}
