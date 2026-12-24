//! Tests de los dos idiomas (prompt 18, R42 y D9): `Diagnosis` son datos sin frases hechas, y todo
//! lo que se enseña sale entero en español o en inglés. Lo que esperan sale del prompt 18 y de
//! `PLANS.md`, no del código; los golden en inglés del caso amwall están en `tests/golden/`.

use rewall_model::{RegistryView, SignatureReason, UnreadableDrive, WindowsCode, WindowsError};

use super::*;
use crate::texts::{Label, notes::note};
use crate::{IdentityStatus, KnownName, Note, OwnerName, TextOptions, render_text_with};

/// Palabras que solo salen en un texto en español, sin contar las que llevan tilde o eñe.
const SPANISH: &[&str] = &[
    "el",
    "la",
    "los",
    "las",
    "un",
    "una",
    "de",
    "del",
    "que",
    "para",
    "por",
    "con",
    "sin",
    "su",
    "sus",
    "ya",
    "este",
    "esta",
    "si",
    "lo",
    "le",
    "se",
    "y",
    "o",
    "filtro",
    "filtros",
    "subcapa",
    "subcapas",
    "peso",
    "permiso",
    "bloqueo",
    "regla",
    "programa",
    "proveedor",
    "servicio",
    "nada",
    "borrar",
    "clave",
    "rango",
];

/// Comprueba que un texto en inglés no lleva nada en español. Lo que va entre comillas y las rutas
/// son nombres de fuera y no se miran.
#[track_caller]
pub(super) fn assert_english(text: &str) {
    assert!(!text.contains(['«', '»', '¿', '¡']), "{text}");
    let mut own = String::new();
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '“' => quoted = true,
            '”' => quoted = false,
            _ if !quoted => own.push(c),
            _ => {}
        }
    }
    for word in own.split_whitespace().filter(|w| !w.contains('\\')) {
        let word = word.trim_matches(|c: char| !c.is_alphanumeric());
        assert!(
            !word.chars().any(|c| c.is_alphabetic() && !c.is_ascii()),
            "«{word}» en: {text}"
        );
        assert!(
            !SPANISH.contains(&word.to_lowercase().as_str()),
            "«{word}» en: {text}"
        );
    }
}

/// Lo que tiene que cumplir cualquier diagnóstico. La llama [`flat_text`], así que pasa por ella
/// cada caso de los demás tests.
#[track_caller]
pub(super) fn check_both_languages(d: &Diagnosis) {
    // Va y vuelve por el pipe, y no lleva ninguna frase ya redactada.
    assert_eq!(round_trip(d), *d);
    let data = serde_json::to_string(d).expect("se escribe");
    for lang in Lang::ALL {
        for n in &d.notes {
            let text = note(lang, n);
            assert!(!data.contains(&text), "«{text}» en {data}");
        }
        // Los dos idiomas caben en el ancho, también con los detalles.
        let options = TextOptions {
            details: true,
            ..TextOptions::default()
        };
        let text = render_text_with(d, lang, &options);
        for line in text.lines() {
            assert!(
                line.chars().count() <= 76 || !line.trim().contains(' '),
                "línea demasiado larga: {line:?}"
            );
        }
    }
    let options = TextOptions {
        details: true,
        ..TextOptions::default()
    };
    assert_english(&render_text_with(
        &without_outside_texts(d),
        Lang::En,
        &options,
    ));
}

/// El mismo diagnóstico sin los textos de fuera que salen sin comillas (el nombre del programa, su
/// editor, su firmante, lo que dice Windows y las descripciones), que pueden estar en español.
fn without_outside_texts(d: &Diagnosis) -> Diagnosis {
    let mut d = d.clone();
    d.program.name = None;
    if let Some(IdentityStatus::Known(identity)) = &mut d.program.identity {
        identity.version = None;
        match &mut identity.signature {
            Signature::Valid { signer, .. } => *signer = Some("Acme".into()),
            Signature::Invalid { signer, reason, .. } => {
                *signer = Some("Acme".into());
                *reason = SignatureReason::UserRoot;
            }
            Signature::Unsigned { .. } | Signature::Unknown { .. } => {}
        }
    }
    if let Some(IdentityStatus::Unknown { reason }) = &mut d.program.identity
        && matches!(reason, ProbeReason::Windows(_))
    {
        *reason = ProbeReason::NotFound;
    }
    if let Some(filter) = &mut d.filter {
        filter.description.clear();
    }
    if let Some(provider) = &mut d.provider {
        provider.description.clear();
    }
    d
}

fn all_notes() -> Vec<Note> {
    let key = Key::Guid(OTHER_SUBLAYER);
    let owner = OwnerName::Given("Acme".into());
    vec![
        Note::NotADrop { event_type: 9 },
        Note::LayerMissing { layer_id: 48 },
        Note::DiscardLayer {
            layer: "ALE_X".into(),
        },
        Note::FilterGone { filter_id: 7 },
        Note::OtherLayer {
            filter_id: 7,
            filter_layer: "ALE_X".into(),
            event_layer: "ALE_Y".into(),
        },
        Note::ProgramNotGiven,
        Note::SameWeightFilters,
        Note::SubLayerMissing { key: key.clone() },
        Note::ProviderMissing { key },
        Note::NotABlock {
            action: "FWP_ACTION_PERMIT".into(),
        },
        Note::Capability,
        Note::Callout,
        Note::HardPermitOverrides {
            owner: owner.clone(),
        },
        Note::TieWithRewall { weight: 0xFFFF },
        Note::OwnerUnknown { owner },
        Note::PersistentOrphan,
        Note::CannotCompare,
        Note::PermitLetterCase {
            filter_id: 7,
            filter_name: "Acme".into(),
            owner: OwnerName::Given("Acme".into()),
            letter: '\u{d1}',
            more: 0,
        },
        Note::PermitLetterCase {
            filter_id: 7,
            filter_name: "Acme".into(),
            owner: OwnerName::Given("Acme".into()),
            letter: 'P',
            more: 3,
        },
    ]
}

#[test]
fn cada_nota_se_redacta_en_los_dos_idiomas_y_viaja_como_datos() {
    for n in all_notes() {
        let (es, en) = (note(Lang::Es, &n), note(Lang::En, &n));
        assert_ne!(es, en);
        assert_english(&en);
        let json = serde_json::to_string(&n).unwrap();
        assert!(!json.contains(' '), "una nota son datos: {json}");
        assert_eq!(serde_json::from_str::<Note>(&json).unwrap(), n);
    }
}

#[test]
fn las_etiquetas_caben_en_su_columna_en_los_dos_idiomas() {
    for label in Label::ALL {
        for lang in Lang::ALL {
            let text = label.text(lang);
            assert!(
                text.chars().count() <= crate::render::LABEL_WIDTH,
                "{text:?} no cabe"
            );
        }
        assert_english(label.text(Lang::En));
        if label != Label::Rewall {
            assert_ne!(label.text(Lang::Es), label.text(Lang::En));
        }
    }
}

#[test]
fn los_nombres_de_la_tabla_se_traducen_salvo_los_de_productos() {
    for name in KnownName::ALL {
        let (es, en) = (name.text(Lang::Es), name.text(Lang::En));
        assert_english(en);
        let product = matches!(
            name,
            KnownName::Simplewall | KnownName::Amwall | KnownName::Rewall
        );
        assert_eq!(es == en, product, "{name:?}: {es} / {en}");
    }
}

/// El caso A con el Firewall de Windows: su nombre lo pone ReWALL, así que se traduce en el texto,
/// en las acciones y en el JSON, y en los datos no va escrito en ningún idioma.
#[test]
fn el_nombre_del_firewall_de_windows_sale_en_el_idioma_que_se_pide() {
    let snap = snapshot(
        vec![],
        vec![],
        vec![filter(
            70,
            "Query User",
            ActionType::Block,
            wk::FWPM_SUBLAYER_MPSSVC_WF,
            Some(wk::FWPM_PROVIDER_MPSSVC_WF),
        )],
    );
    let probe = FakeProbe::default().with_service("mpssvc", true);
    let d = explain_event(&snap, &drop_event(70), &probe);
    check_both_languages(&d);

    let data = serde_json::to_value(&d).unwrap();
    let known = serde_json::json!({ "known": "windows_firewall" });
    assert_eq!(data["owner"]["name"], known);
    assert_eq!(data["actions"][0]["overrides"], known);
    for (lang, name) in [
        (Lang::Es, "Firewall de Windows"),
        (Lang::En, "Windows Firewall"),
    ] {
        let json: serde_json::Value =
            serde_json::from_str(&render_json(&d, lang).unwrap()).unwrap();
        assert_eq!(json["owner"]["name"], name);
        assert_eq!(json["actions"][0]["overrides"], name);
        assert!(render_text(&d, lang).contains(name));
    }
}

/// Lo que no se pudo comprobar se dice en el idioma de quien lo lee, y el mensaje de Windows se
/// deja como venga.
#[test]
fn los_errores_se_redactan_en_el_idioma_que_se_pide() {
    let probe = FakeProbe {
        services_fail: true,
        uninstall_fail: true,
        identity_fail: true,
        ..FakeProbe::with_files(&[JAVA_DOS])
    };
    let d = explain_event(&foreign(0x1000, Some("acmesvc")), &drop_event(500), &probe);
    for (lang, reason, service) in [
        (
            Lang::Es,
            "No se sabe quién lo hizo ni quién lo firma: acceso denegado.",
            "no se pudo comprobar el servicio «acmesvc»: acceso denegado",
        ),
        (
            Lang::En,
            "It is not known who made it or who signed it: acceso denegado.",
            "could not check the service “acmesvc”: acceso denegado",
        ),
    ] {
        let text = render_text(&d, lang);
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(flat.contains(reason), "{text}");
        let json: serde_json::Value =
            serde_json::from_str(&render_json(&d, lang).unwrap()).unwrap();
        assert_eq!(json["owner"]["evidence"][0]["kind"], "service_unchecked");
        assert_eq!(json["owner"]["evidence"][0]["error"], service);
        assert_eq!(json["program"]["identity"]["reason"], "acceso denegado");
    }
    let data = serde_json::to_string(&d).unwrap();
    assert!(!data.contains("no se pudo"), "{data}");
}

/// Los motivos que pone ReWALL (no Windows) también se traducen dentro de la frase.
#[test]
fn un_motivo_de_rewall_se_traduce_dentro_de_su_frase() {
    let mut d = explain_event(
        &foreign(0x1000, None),
        &drop_event(500),
        &FakeProbe::with_files(&[JAVA_DOS]),
    );
    let error = WindowsError {
        code: WindowsCode::Win32(5),
        message: "Access is denied.".into(),
    };
    for reason in [
        ProbeReason::Link,
        ProbeReason::Oplock,
        ProbeReason::Changed,
        ProbeReason::Registry {
            view: RegistryView::Machine64,
            error: error.clone(),
        },
        ProbeReason::UnreadableDrives {
            drives: vec![UnreadableDrive {
                drive: "D:".into(),
                error,
            }],
        },
    ] {
        d.program.identity = Some(IdentityStatus::Unknown { reason });
        check_both_languages(&d);
    }
}
