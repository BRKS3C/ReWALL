//! Lo que se le quita a quien no es administrador (D19): las rutas de programas que no son el suyo.
//!
//! Un bloqueo del sistema, o el propio, puede nombrar programas de otros usuarios: en las condiciones del
//! filtro, en los ejemplos de "por qué otros sí", en las pruebas de su dueño y en los nombres que ponen los
//! cortafuegos a sus objetos. Los instalados para todos (Archivos de programa y `System32`) se quedan en las
//! pruebas: cualquiera puede verlos.
//!
//! Además de lo que se quita por su nombre, **cualquier texto con una barra invertida** que no sea la ruta del
//! propio programa se cambia por «…», también en los campos que se añadan en el futuro.

use std::collections::HashSet;

use rewall_diag::{Diagnosis, Evidence, OwnerStatus, StatusReport, app_id_key};
use rewall_ipc::BlockEntry;
use rewall_model::ConditionValue;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::protected::Protected;

/// Lo que queda en el sitio de un texto quitado.
const HIDDEN: &str = "…";

pub(super) fn entry(mut entry: BlockEntry, installed: &Protected) -> Option<BlockEntry> {
    entry.diagnosis = diagnosis(entry.diagnosis, installed)?;
    Some(entry)
}

/// `None` si no se puede asegurar que no lleva nada ajeno: entonces no sale.
pub(super) fn diagnosis(mut diagnosis: Diagnosis, installed: &Protected) -> Option<Diagnosis> {
    let program = &diagnosis.program;
    let own: HashSet<String> = [program.nt_path.as_deref(), program.path.as_deref()]
        .into_iter()
        .flatten()
        .map(app_id_key)
        .collect();
    if let Some(filter) = &mut diagnosis.filter {
        filter
            .conditions
            .retain(|condition| harmless(&condition.value, &own));
    }
    if let Some(others) = &mut diagnosis.others {
        others.examples.clear();
    }
    if let Some(owner) = &mut diagnosis.owner {
        evidence(owner, installed, &own);
    }
    // El programa es el que pregunta o el del bloqueo, la consulta es la suya, y las pruebas ya están
    // filtradas.
    scrub(&diagnosis, &["program", "query", "evidence"], &own)
}

pub(super) fn status(mut report: StatusReport, installed: &Protected) -> Option<StatusReport> {
    let none = HashSet::new();
    let providers = report.providers.iter_mut().map(|p| &mut p.owner);
    let sublayers = report.sublayers.iter_mut().map(|s| &mut s.owner);
    for owner in providers.chain(sublayers) {
        evidence(owner, installed, &none);
    }
    scrub(&report, &["evidence", "history", "source"], &none)
}

/// Fuera las pruebas sobre programas que no son del que pregunta ni están instalados para todos.
fn evidence(owner: &mut OwnerStatus, installed: &Protected, own: &HashSet<String>) {
    owner.evidence.retain(|evidence| match evidence {
        Evidence::Program { nt_path, .. } => {
            own.contains(&app_id_key(nt_path)) || installed.contains(nt_path)
        }
        _ => true,
    });
}

/// Si el valor de una condición no puede nombrar un programa, o nombra el propio.
fn harmless(value: &ConditionValue, own: &HashSet<String>) -> bool {
    match value {
        ConditionValue::Blob(_) => value
            .blob_as_utf16()
            .is_some_and(|path| own.contains(&app_id_key(&path))),
        ConditionValue::String(text) => own.contains(&app_id_key(text)),
        ConditionValue::Unknown { .. } => false,
        ConditionValue::Range { low, high } => harmless(low, own) && harmless(high, own),
        _ => true,
    }
}

/// Cambia por [`HIDDEN`] cada texto con una barra invertida que no sea la ruta propia, fuera de los campos
/// `skip`.
fn scrub<T: Serialize + DeserializeOwned>(
    value: &T,
    skip: &[&str],
    own: &HashSet<String>,
) -> Option<T> {
    fn walk(value: &mut Value, skip: &[&str], own: &HashSet<String>) {
        match value {
            Value::String(text) if text.contains('\\') && !own.contains(&app_id_key(text)) => {
                HIDDEN.clone_into(text);
            }
            Value::Array(items) => items.iter_mut().for_each(|item| walk(item, skip, own)),
            Value::Object(fields) => {
                for (name, field) in fields.iter_mut() {
                    if !skip.contains(&name.as_str()) {
                        walk(field, skip, own);
                    }
                }
            }
            _ => {}
        }
    }
    let mut tree = serde_json::to_value(value).ok()?;
    walk(&mut tree, skip, own);
    serde_json::from_value(tree).ok()
}
