//! Lee el JSON que enseña la CLI (`--json`) con los tipos de `rewall-diag`.
//!
//! Desde el prompt 18, `Diagnosis` y `StatusReport` son datos sin frases, y la CLI enseña esos
//! datos con los textos ya redactados: las notas, los nombres de los dueños y los motivos. Aquí se
//! comprueba que esos campos son texto y se ponen en su lugar los datos equivalentes; todo lo demás
//! tiene que leerse, campo a campo, con el esquema de siempre.

use rewall_diag::{Diagnosis, StatusReport};
use serde_json::{Value, json};

/// Un diagnóstico de la CLI. Las notas se comprueban y se quitan: del texto no se vuelve al dato.
#[track_caller]
pub fn diagnosis(mut value: Value) -> Diagnosis {
    for note in value["notes"].as_array_mut().expect("las notas").drain(..) {
        assert!(!text(&note).is_empty(), "una nota vacía");
    }
    let identity = &mut value["program"]["identity"];
    replace(identity, "reason", reason);
    if let Some(signature) = identity.get_mut("signature") {
        replace(signature, "reason", reason);
    }
    if !value["owner"].is_null() {
        owner(&mut value["owner"]);
    }
    for action in value["actions"].as_array_mut().expect("las acciones") {
        replace(action, "overrides", name);
        replace(action, "owner_name", name);
    }
    serde_json::from_value(value).expect("lo demás es un Diagnosis")
}

/// El informe de `rewall status --json`.
#[track_caller]
pub fn status(mut value: Value) -> StatusReport {
    for list in ["sublayers", "providers"] {
        for item in value[list].as_array_mut().expect("una lista") {
            owner(&mut item["owner"]);
        }
    }
    replace(
        &mut value["events"],
        "reason",
        |text| json!({ "kind": "api", "call": "", "code": 0, "message": text }),
    );
    serde_json::from_value(value).expect("lo demás es un StatusReport")
}

#[track_caller]
fn owner(owner: &mut Value) {
    assert!(owner["name"].is_string(), "{owner}");
    replace(owner, "name", name);
    for evidence in owner["evidence"].as_array_mut().expect("las pruebas") {
        replace(
            evidence,
            "error",
            |error| json!({ "what": { "kind": "any_service" }, "reason": reason(error) }),
        );
    }
}

/// Cambia el campo `field`, si está y no es nulo, por el dato que da `data` con su texto.
#[track_caller]
fn replace(object: &mut Value, field: &str, data: impl Fn(&str) -> Value) {
    if let Some(value) = object.get_mut(field).filter(|v| !v.is_null()) {
        *value = data(text(value));
    }
}

fn name(text: &str) -> Value {
    json!({ "given": text })
}

fn reason(text: &str) -> Value {
    json!({ "kind": "windows", "code": "unquoted", "message": text })
}

#[track_caller]
fn text(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("no es un texto: {value}"))
}
