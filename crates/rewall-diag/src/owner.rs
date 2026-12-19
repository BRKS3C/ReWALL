//! El dueño de un filtro: quién es (paso 6) y si sigue instalado (paso 7), versión mínima.
//!
//! Pruebas que mira, de más a menos fiables:
//! - El servicio del proveedor (`serviceName` → [`SystemProbe::service_state`]).
//! - Los programas de las condiciones `ALE_APP_ID` de sus filtros que parecen suyos (su
//!   ejecutable o una de sus carpetas se llaman como el proveedor) → ¿existen?
//!
//! El prompt 09 añade las entradas de desinstalación y la tabla de proveedores conocidos.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rewall_model::{
    Filter, Guid, Key, Provider, ServiceState, StartType, SubLayer, SystemProbe, WfpSnapshot,
    known_name, wellknown as wk,
};

use crate::diagnosis::{Evidence, InstallState, OwnerCategory, OwnerStatus};
use rewall_model::identity::REWALL_PROVIDER;

/// Subcapas del Firewall de Windows: las `MPSSVC_*` de `fwpmu.h` y la de su proveedor IPsec,
/// sacadas del fixture del caso amwall (`tests/fixtures/README.md`).
const FIREWALL_SUBLAYERS: &[Guid] = &[
    wk::FWPM_SUBLAYER_MPSSVC_WF,
    wk::FWPM_SUBLAYER_MPSSVC_WSH,
    wk::FWPM_SUBLAYER_MPSSVC_QUARANTINE,
    wk::FWPM_SUBLAYER_MPSSVC_EDP,
    wk::FWPM_SUBLAYER_MPSSVC_TENANT_RESTRICTIONS,
    wk::FWPM_SUBLAYER_MPSSVC_APP_ISOLATION,
    // "Microsoft Corporation", peso 40961, del proveedor "Microsoft Windows Defender Firewall
    // IPsec".
    Guid::from_u128(0x9ba30013_c84e_47e5_ac6e_1e1aed72fa69),
];

/// Proveedores del Firewall de Windows (todos dicen `serviceName` `mpssvc` en el fixture).
const FIREWALL_PROVIDERS: &[Guid] = &[
    wk::FWPM_PROVIDER_MPSSVC_WF,
    wk::FWPM_PROVIDER_MPSSVC_WSH,
    wk::FWPM_PROVIDER_MPSSVC_EDP,
    wk::FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS,
    wk::FWPM_PROVIDER_MPSSVC_APP_ISOLATION,
    // "Microsoft Windows Defender Firewall IPsec", servicio `MPSSVC`.
    Guid::from_u128(0x1bebc969_61a5_4732_a177_847a0817862a),
];

/// Servicio del Firewall de Windows.
const FIREWALL_SERVICE: &str = "mpssvc";

/// Como mucho se comprueban estos programas por proveedor: el estado de WFP viene de fuera y
/// no debe provocar un número de consultas sin límite.
pub(crate) const MAX_OWN_PROGRAMS: usize = 8;

fn key_in(key: &Key, set: &[Guid]) -> bool {
    key.guid().is_some_and(|g| set.contains(&g))
}

fn is_firewall_provider(provider: &Provider) -> bool {
    key_in(&provider.key, FIREWALL_PROVIDERS)
        || provider
            .service_name
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case(FIREWALL_SERVICE))
}

/// `true` si la clave es un objeto de Windows de `fwpmu.h` con ese prefijo.
fn is_builtin(key: &Key, prefix: &str) -> bool {
    key.guid()
        .and_then(known_name)
        .is_some_and(|n| n.starts_with(prefix))
}

fn is_windows_provider_key(snapshot: &WfpSnapshot, key: &Key) -> bool {
    is_builtin(key, "FWPM_PROVIDER_")
        || key_in(key, FIREWALL_PROVIDERS)
        || snapshot.provider(key).is_some_and(is_firewall_provider)
}

/// `true` si la subcapa es de Windows: de `fwpmu.h` o de un proveedor de Windows.
pub(crate) fn is_windows_sublayer(snapshot: &WfpSnapshot, sublayer: &SubLayer) -> bool {
    is_builtin(&sublayer.key, "FWPM_SUBLAYER_")
        || key_in(&sublayer.key, FIREWALL_SUBLAYERS)
        || sublayer
            .provider_key
            .as_ref()
            .is_some_and(|k| is_windows_provider_key(snapshot, k))
}

/// Categoría del dueño de un filtro.
///
/// Lo de ReWALL se reconoce solo por el proveedor que responde del filtro (el suyo o, si no
/// tiene, el de su subcapa): un filtro con el proveedor de otro programa metido en la subcapa
/// de ReWALL es ajeno, y lo ajeno no se toca sin permiso.
pub(crate) fn category(
    snapshot: &WfpSnapshot,
    filter: &Filter,
    provider: Option<&Provider>,
) -> OwnerCategory {
    let provider_key = snapshot.effective_provider(filter);
    if provider_key.is_some_and(|k| *k == REWALL_PROVIDER) {
        return OwnerCategory::Rewall;
    }
    if key_in(&filter.sublayer_key, FIREWALL_SUBLAYERS)
        || provider_key.is_some_and(|k| key_in(k, FIREWALL_PROVIDERS))
        || provider.is_some_and(is_firewall_provider)
    {
        return OwnerCategory::WindowsFirewall;
    }
    let windows = match provider_key {
        Some(key) => is_windows_provider_key(snapshot, key),
        None => snapshot
            .sublayer(&filter.sublayer_key)
            .is_some_and(|s| is_windows_sublayer(snapshot, s)),
    };
    if windows {
        OwnerCategory::Windows
    } else {
        OwnerCategory::ThirdParty
    }
}

/// Quién es el dueño del filtro y si sigue instalado.
pub(crate) fn assess(
    snapshot: &WfpSnapshot,
    filter: &Filter,
    provider: Option<&Provider>,
    probe: &dyn SystemProbe,
) -> OwnerStatus {
    let category = category(snapshot, filter, provider);
    let name = match category {
        OwnerCategory::Rewall => "ReWALL".to_owned(),
        OwnerCategory::WindowsFirewall => "Firewall de Windows".to_owned(),
        OwnerCategory::Windows | OwnerCategory::ThirdParty => provider.map_or_else(
            || {
                snapshot
                    .sublayer(&filter.sublayer_key)
                    .map_or_else(|| filter.sublayer_key.to_string(), |s| s.name.clone())
            },
            |p| p.name.clone(),
        ),
    };
    if category == OwnerCategory::Rewall {
        return OwnerStatus {
            name,
            category,
            state: InstallState::Installed,
            evidence: vec![Evidence::OwnProvider],
        };
    }

    let mut evidence = Vec::new();
    let service_name = provider.and_then(|p| p.service_name.clone()).or_else(|| {
        (category == OwnerCategory::WindowsFirewall).then(|| FIREWALL_SERVICE.to_owned())
    });
    let service = match service_name {
        Some(name) => match probe.service_state(&name) {
            Ok(state) => {
                evidence.push(Evidence::Service { name, state });
                Some(Ok(state))
            }
            Err(e) => {
                evidence.push(Evidence::ServiceUnchecked {
                    name,
                    error: e.to_string(),
                });
                Some(Err(()))
            }
        },
        None => {
            if category == OwnerCategory::Windows {
                evidence.push(Evidence::BuiltIn);
            } else {
                evidence.push(Evidence::NoServiceDeclared);
            }
            None
        }
    };

    if category == OwnerCategory::ThirdParty
        && let Some(provider) = provider
    {
        for nt_path in own_programs(snapshot, provider) {
            evidence.push(check_program(&nt_path, &provider.name, probe));
        }
    }

    let state = decide(category, service, &evidence);
    OwnerStatus {
        name,
        category,
        state,
        evidence,
    }
}

/// Decide el estado a partir de las pruebas.
fn decide(
    category: OwnerCategory,
    service: Option<Result<ServiceState, ()>>,
    evidence: &[Evidence],
) -> InstallState {
    let programs = evidence.iter().filter_map(|e| match e {
        Evidence::Program {
            exists,
            folder_exists,
            ..
        } => Some((*exists, *folder_exists)),
        _ => None,
    });
    let (mut any_exists, mut strong_missing, mut weak_missing) = (false, false, false);
    for (exists, folder_exists) in programs {
        match (exists, folder_exists) {
            (Some(true), _) => any_exists = true,
            (Some(false), Some(false)) => strong_missing = true,
            (Some(false), _) => weak_missing = true,
            (None, _) => {}
        }
    }
    if matches!(service, Some(Ok(ServiceState::Present { .. }))) || any_exists {
        return InstallState::Installed;
    }
    match service {
        Some(Ok(ServiceState::Missing)) => InstallState::NotInstalled,
        None if category == OwnerCategory::Windows => InstallState::Installed,
        None if strong_missing => InstallState::NotInstalled,
        None | Some(Err(())) if strong_missing || weak_missing => {
            InstallState::ProbablyNotInstalled
        }
        _ => InstallState::Unknown,
    }
}

/// Texto normalizado para comparar nombres: minúsculas y solo letras y números.
fn normalize(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Rutas NT de las condiciones `ALE_APP_ID` de los filtros del proveedor que parecen suyas,
/// sin repetir y como mucho [`MAX_OWN_PROGRAMS`].
pub(crate) fn own_programs(snapshot: &WfpSnapshot, provider: &Provider) -> Vec<String> {
    let name = normalize(&provider.name);
    // Un nombre de menos de 3 letras casaría con cualquier cosa.
    if name.chars().count() < 3 {
        return Vec::new();
    }
    let mut paths = BTreeSet::new();
    let conditions = snapshot
        .filters()
        .iter()
        .filter(|f| snapshot.effective_provider(f) == Some(&provider.key))
        .flat_map(|f| f.conditions.iter())
        .filter(|c| c.field == wk::FWPM_CONDITION_ALE_APP_ID);
    for condition in conditions {
        let Some(path) = condition.value.blob_as_utf16() else {
            continue;
        };
        let path = path.to_lowercase();
        if matching_folder(&path, &name).is_some() || exe_matches(&path, &name) {
            paths.insert(path);
            if paths.len() == MAX_OWN_PROGRAMS {
                break;
            }
        }
    }
    paths.into_iter().collect()
}

/// `true` si el ejecutable, sin extensión, se llama como el proveedor.
fn exe_matches(nt_path: &str, name: &str) -> bool {
    let exe = nt_path.rsplit('\\').next().unwrap_or(nt_path);
    let stem = exe.rsplit_once('.').map_or(exe, |(stem, _)| stem);
    normalize(stem) == name
}

/// La carpeta más profunda de la ruta que se llama como el proveedor: cuántos componentes de
/// la ruta llegan hasta ella (contando el vacío del principio).
fn matching_folder(path: &str, name: &str) -> Option<usize> {
    let parts: Vec<&str> = path.split('\\').collect();
    let folders = parts.len().saturating_sub(1);
    (1..folders)
        .rev()
        .find(|&i| normalize(parts[i]) == name)
        .map(|i| i + 1)
}

/// Comprueba si un programa del proveedor (y su carpeta) siguen ahí.
fn check_program(nt_path: &str, provider_name: &str, probe: &dyn SystemProbe) -> Evidence {
    let mut error = None;
    let dos = match probe.nt_to_dos_path(nt_path) {
        Ok(dos) => dos,
        Err(e) => {
            error = Some(e.to_string());
            None
        }
    };
    let (mut exists, mut folder, mut folder_exists) = (None, None, None);
    if let Some(dos) = &dos {
        match probe.file_exists(dos) {
            Ok(e) => exists = Some(e),
            Err(e) => error = Some(e.to_string()),
        }
        let dos_text = dos.to_string_lossy();
        if let Some(depth) = matching_folder(&dos_text, &normalize(provider_name)) {
            let dir: PathBuf = dos_text
                .split('\\')
                .take(depth)
                .collect::<Vec<_>>()
                .join("\\")
                .into();
            match probe.file_exists(&dir) {
                Ok(e) => folder_exists = Some(e),
                Err(e) => error = Some(e.to_string()),
            }
            folder = Some(dir.to_string_lossy().into_owned());
        }
    }
    Evidence::Program {
        nt_path: nt_path.to_owned(),
        path: dos
            .as_deref()
            .map(Path::to_string_lossy)
            .map(|p| p.into_owned()),
        exists,
        folder,
        folder_exists,
        error,
    }
}

/// Frase corta de una prueba, para el texto ("no tiene servicio", "su carpeta ya no existe").
pub(crate) fn evidence_phrase(evidence: &Evidence) -> Option<String> {
    Some(match evidence {
        Evidence::OwnProvider | Evidence::BuiltIn => return None,
        Evidence::NoServiceDeclared => "no tiene servicio".to_owned(),
        Evidence::Service {
            name,
            state: ServiceState::Missing,
        } => format!("su servicio «{name}» ya no existe"),
        Evidence::Service {
            name,
            state:
                ServiceState::Present {
                    start_type: StartType::Disabled,
                    ..
                },
        } => format!("su servicio «{name}» existe, pero está deshabilitado"),
        Evidence::Service {
            name,
            state: ServiceState::Present { running: true, .. },
        } => format!("su servicio «{name}» está en marcha"),
        Evidence::Service { name, .. } => {
            format!("su servicio «{name}» existe, aunque está parado")
        }
        Evidence::ServiceUnchecked { name, .. } => {
            format!("no se pudo comprobar su servicio «{name}»")
        }
        Evidence::Program {
            exists: Some(true),
            path,
            nt_path,
            ..
        } => format!(
            "su programa sigue en {}",
            path.as_deref().unwrap_or(nt_path)
        ),
        Evidence::Program {
            exists: Some(false),
            folder_exists: Some(false),
            ..
        } => "su carpeta ya no existe".to_owned(),
        Evidence::Program {
            exists: Some(false),
            folder_exists: Some(true),
            ..
        } => "su programa ya no está, aunque su carpeta sigue".to_owned(),
        Evidence::Program {
            exists: Some(false),
            ..
        } => "su programa ya no está".to_owned(),
        Evidence::Program { exists: None, .. } => "no se pudo comprobar su programa".to_owned(),
    })
}
