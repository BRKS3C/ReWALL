//! El dueño de un filtro: quién es (paso 6 de "Pasos para explicar un evento" en `PLANS.md`) y
//! si sigue instalado (paso 7).
//!
//! **Quién es**: la tabla de proveedores conocidos ([`crate::known`]), por la clave del proveedor
//! que responde del filtro o, si no hay ninguno, por la de su subcapa. Si no está en la tabla,
//! los objetos de Windows de `fwpmu.h` y los proveedores del servicio `mpssvc`; y si tampoco,
//! una palabra del nombre o la descripción ("firewall", "VPN"…).
//!
//! **¿Sigue instalado?** Pruebas, de más a menos fiables:
//! 1. El servicio del proveedor (`serviceName` → [`SystemProbe::service_state`]).
//! 2. Los programas de las condiciones `ALE_APP_ID` de sus filtros que parecen suyos (su
//!    ejecutable o una de sus carpetas se llaman como el proveedor) → ¿existen?
//! 3. Las entradas de "Programas instalados" cuyo nombre o editor se parecen al proveedor (o a
//!    los nombres de la tabla).
//! 4. Las pistas de la tabla: sus servicios y dónde se instala su programa.
//!
//! Las reglas, en orden:
//! - Cualquier prueba de que está gana: es lo prudente, porque no se ofrece borrar lo de un
//!   programa que quizá sigue ahí.
//! - Sin ninguna, un servicio declarado que ya no existe dice "no instalado".
//! - Un programa que no está, ni él ni su carpeta (de sus filtros o de la tabla), también, salvo
//!   que haya quedado sin comprobar su servicio o uno de los programas de sus filtros (también
//!   los que deja sin mirar el tope [`MAX_OWN_PROGRAMS`]): lo que no se pudo comprobar impide el
//!   "no".
//! - La pista de la tabla (4) solo dice dónde se instala el producto por defecto. Si un programa
//!   de sus filtros quedó sin comprobar (su volumen no tiene letra, no se pudo traducir la ruta),
//!   puede seguir ahí, instalado en otro sitio (portable, Scoop), y su ausencia en la ubicación
//!   de la tabla no cuenta, ni como fuerte ni como débil. Que esté ahí sí cuenta.
//! - El resto de ausencias dicen "probablemente no instalado", y sin pruebas, "no se sabe".
//! - No aparecer en "Programas instalados" no prueba nada por sí solo (muchos programas no se
//!   registran ahí), pero se muestra.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rewall_model::{
    Filter, Key, KnownFolder, Provider, ServiceState, StartType, SubLayer, SystemProbe,
    UninstallEntry, WfpSnapshot, known_name, wellknown as wk,
};

use crate::diagnosis::{
    CategorySource, Evidence, InstallState, OwnerCategory, OwnerStatus, ProductKind, UninstallMatch,
};
use crate::known::{
    KnownCategory, KnownObject, VolatileProvider, known_provider, known_sublayer,
    known_volatile_provider,
};
use crate::text::display_text;

/// Servicio del Firewall de Windows.
const FIREWALL_SERVICE: &str = "mpssvc";

/// Como mucho se comprueban estos programas por proveedor: el estado de WFP viene de fuera y
/// no debe provocar un número de consultas sin límite.
pub(crate) const MAX_OWN_PROGRAMS: usize = 8;

/// Como mucho se citan estas entradas de "Programas instalados" que se parecen al dueño.
pub(crate) const MAX_UNINSTALL_MATCHES: usize = 3;

/// Un nombre normalizado de menos letras casaría con cualquier cosa.
const MIN_NAME_LEN: usize = 3;

/// Los textos que llegan del registro se citan como mucho con estos caracteres.
const MAX_QUOTED_CHARS: usize = 120;

/// Palabras que dicen qué clase de programa es, en el orden en que se buscan: una VPN que
/// habla de "firewall" (su *kill switch*) es una VPN, y un antivirus con cortafuegos, un
/// antivirus. Se comparan con las palabras del nombre y la descripción, sin mayúsculas ni
/// signos, y con cada par de palabras seguidas juntas ("kill switch" → `killswitch`).
const KEYWORDS: &[(ProductKind, &[&str])] = &[
    (
        ProductKind::Vpn,
        &[
            "vpn",
            "wireguard",
            "openvpn",
            "wintun",
            "killswitch",
            "nordvpn",
            "protonvpn",
            "mullvad",
        ],
    ),
    (
        ProductKind::Antivirus,
        &[
            "antivirus",
            "antimalware",
            "malware",
            "kaspersky",
            "eset",
            "avast",
            "avg",
            "bitdefender",
            "norton",
            "mcafee",
            "sophos",
            "malwarebytes",
            "trendmicro",
            "endpointprotection",
            "internetsecurity",
        ],
    ),
    (
        ProductKind::Firewall,
        &[
            "firewall",
            "cortafuegos",
            "simplewall",
            "tinywall",
            "glasswire",
            "portmaster",
            "netlimiter",
        ],
    ),
];

// ---------------------------------------------------------------------------------------------
// Quién es
// ---------------------------------------------------------------------------------------------

/// Quién es el dueño.
struct Identity {
    category: OwnerCategory,
    kind: Option<ProductKind>,
    source: CategorySource,
    known: Option<&'static KnownObject>,
}

impl Identity {
    fn built_in(category: OwnerCategory) -> Self {
        Self {
            category,
            kind: None,
            source: CategorySource::BuiltIn,
            known: None,
        }
    }
}

/// La entrada de la tabla del dueño: la de su proveedor o, si el filtro no tiene proveedor que
/// responda, la de su subcapa. Lo de ReWALL y sus tests se reconoce solo por el proveedor: un
/// filtro sin proveedor en la subcapa de ReWALL no se da por suyo.
fn known_owner(
    provider_key: Option<&Key>,
    sublayer_key: Option<&Key>,
) -> Option<&'static KnownObject> {
    match provider_key {
        Some(key) => key.guid().and_then(known_provider),
        None => sublayer_key
            .and_then(Key::guid)
            .and_then(known_sublayer)
            .filter(|k| {
                !matches!(
                    k.category,
                    KnownCategory::Rewall | KnownCategory::RewallTests
                )
            }),
    }
}

/// El proveedor de Windows de GUID cambiante que es `provider`, si todo cuadra: su nombre y su
/// descripción exactos, sin servicio, sin ser el proveedor de ninguna subcapa y con todos sus
/// filtros en su subcapa de Windows. Si algo no cuadra (otro programa que copie la descripción,
/// por ejemplo), `None`: es de otro programa, como cualquier otro.
fn volatile_windows_provider(
    snapshot: &WfpSnapshot,
    provider: &Provider,
) -> Option<&'static VolatileProvider> {
    let volatile = known_volatile_provider(&provider.name, &provider.description)?;
    let sublayer = Key::Guid(volatile.sublayer);
    // Con los índices de la foto, no recorriéndola entera por cada proveedor (auditoría de la
    // fase 1, F-9fc9003852). Si ninguna subcapa es suya, los filtros de los que responde son
    // justo los que lo llevan como `providerKey`.
    let fits = provider.service_name.as_deref().is_none_or(str::is_empty)
        && snapshot.sublayer(&sublayer).is_some()
        && snapshot
            .sublayers_of_provider(&provider.key)
            .next()
            .is_none()
        && snapshot
            .filters_of_provider(&provider.key)
            .all(|f| f.sublayer_key == sublayer);
    fits.then_some(volatile)
}

/// `true` si la clave es la de un objeto de la tabla de Windows o de su Firewall.
fn known_windows(known: Option<&KnownObject>) -> bool {
    known.is_some_and(|k| {
        matches!(
            k.category,
            KnownCategory::Windows | KnownCategory::WindowsFirewall
        )
    })
}

fn is_firewall_provider(provider: &Provider) -> bool {
    provider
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
        || known_windows(key.guid().and_then(known_provider))
        || snapshot.provider(key).is_some_and(is_firewall_provider)
}

/// `true` si la subcapa es de Windows: de la tabla, de `fwpmu.h` o de un proveedor de Windows.
pub(crate) fn is_windows_sublayer(snapshot: &WfpSnapshot, sublayer: &SubLayer) -> bool {
    known_windows(sublayer.key.guid().and_then(known_sublayer))
        || is_builtin(&sublayer.key, "FWPM_SUBLAYER_")
        || sublayer
            .provider_key
            .as_ref()
            .is_some_and(|k| is_windows_provider_key(snapshot, k))
}

/// Quién es el dueño de lo que responde `provider_key` (el proveedor que responde de un filtro o
/// de una subcapa) o, si no hay proveedor, de lo que está en la subcapa `sublayer_key`.
fn identify(
    snapshot: &WfpSnapshot,
    provider_key: Option<&Key>,
    sublayer_key: Option<&Key>,
    provider: Option<&Provider>,
) -> Identity {
    let by_table = known_owner(provider_key, sublayer_key).map(|known| {
        (
            known,
            CategorySource::Table {
                key: Key::Guid(known.key),
            },
        )
    });
    let by_description = || {
        provider
            .filter(|p| Some(&p.key) == provider_key)
            .and_then(|p| volatile_windows_provider(snapshot, p))
            .map(|v| {
                (
                    &v.entry,
                    CategorySource::Description {
                        sublayer: Key::Guid(v.sublayer),
                    },
                )
            })
    };
    if let Some((known, source)) = by_table.or_else(by_description) {
        let (category, kind) = match known.category {
            KnownCategory::Rewall => (OwnerCategory::Rewall, None),
            KnownCategory::RewallTests => (OwnerCategory::RewallTests, None),
            KnownCategory::WindowsFirewall => (OwnerCategory::WindowsFirewall, None),
            KnownCategory::Windows => (OwnerCategory::Windows, None),
            KnownCategory::Firewall => (OwnerCategory::ThirdParty, Some(ProductKind::Firewall)),
            KnownCategory::Vpn => (OwnerCategory::ThirdParty, Some(ProductKind::Vpn)),
            KnownCategory::Antivirus => (OwnerCategory::ThirdParty, Some(ProductKind::Antivirus)),
        };
        return Identity {
            category,
            kind,
            source,
            known: Some(known),
        };
    }
    if provider.is_some_and(is_firewall_provider) {
        return Identity::built_in(OwnerCategory::WindowsFirewall);
    }
    let sublayer = sublayer_key.and_then(|k| snapshot.sublayer(k));
    let windows = match provider_key {
        Some(key) => is_windows_provider_key(snapshot, key),
        None => sublayer.is_some_and(|s| is_windows_sublayer(snapshot, s)),
    };
    if windows {
        return Identity::built_in(OwnerCategory::Windows);
    }
    // Por el nombre y la descripción del proveedor o, si no está, de la subcapa.
    let text = match (provider, sublayer) {
        (Some(p), _) => format!("{} {}", p.name, p.description),
        (None, Some(s)) => format!("{} {}", s.name, s.description),
        (None, None) => String::new(),
    };
    let (kind, source) = match keyword_kind(&text) {
        Some((kind, word)) => (
            kind,
            CategorySource::Keyword {
                word: word.to_owned(),
            },
        ),
        None => (ProductKind::Unknown, CategorySource::Unknown),
    };
    Identity {
        category: OwnerCategory::ThirdParty,
        kind: Some(kind),
        source,
        known: None,
    }
}

/// La clase de programa que dice una palabra del texto, y la palabra.
fn keyword_kind(text: &str) -> Option<(ProductKind, &'static str)> {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let pairs: Vec<String> = words.windows(2).map(|w| w.concat()).collect();
    KEYWORDS.iter().find_map(|(kind, keywords)| {
        keywords
            .iter()
            .find(|k| words.iter().chain(&pairs).any(|w| w == *k))
            .map(|k| (*kind, *k))
    })
}

// ---------------------------------------------------------------------------------------------
// ¿Sigue instalado?
// ---------------------------------------------------------------------------------------------

/// Quién es el dueño del filtro y si sigue instalado.
pub(crate) fn assess(
    snapshot: &WfpSnapshot,
    filter: &Filter,
    provider: Option<&Provider>,
    probe: &dyn SystemProbe,
) -> OwnerStatus {
    assess_by(
        snapshot,
        snapshot.effective_provider(filter),
        Some(&filter.sublayer_key),
        provider,
        probe,
    )
}

/// Quién es el dueño de un proveedor y si sigue instalado (`rewall status`).
pub(crate) fn assess_provider(
    snapshot: &WfpSnapshot,
    provider: &Provider,
    probe: &dyn SystemProbe,
) -> OwnerStatus {
    assess_by(snapshot, Some(&provider.key), None, Some(provider), probe)
}

/// Quién es el dueño de una subcapa y si sigue instalado: el de su proveedor o, si no tiene,
/// el que digan su clave y su nombre (`rewall status`).
pub(crate) fn assess_sublayer(
    snapshot: &WfpSnapshot,
    sublayer: &SubLayer,
    probe: &dyn SystemProbe,
) -> OwnerStatus {
    let provider = sublayer
        .provider_key
        .as_ref()
        .and_then(|k| snapshot.provider(k));
    assess_by(
        snapshot,
        sublayer.provider_key.as_ref(),
        Some(&sublayer.key),
        provider,
        probe,
    )
}

/// El dueño de lo que responde `provider_key` o, sin proveedor, de lo que está en la subcapa
/// `sublayer_key`, y si sigue instalado.
fn assess_by(
    snapshot: &WfpSnapshot,
    provider_key: Option<&Key>,
    sublayer_key: Option<&Key>,
    provider: Option<&Provider>,
    probe: &dyn SystemProbe,
) -> OwnerStatus {
    let identity = identify(snapshot, provider_key, sublayer_key, provider);
    let name = match identity.category {
        OwnerCategory::Rewall => "ReWALL".to_owned(),
        OwnerCategory::RewallTests => "tests de ReWALL".to_owned(),
        OwnerCategory::WindowsFirewall => "Firewall de Windows".to_owned(),
        OwnerCategory::Windows | OwnerCategory::ThirdParty => match (identity.known, provider) {
            (Some(known), _) => known.name.to_owned(),
            (None, Some(p)) => p.name.clone(),
            (None, None) => match sublayer_key {
                Some(key) => snapshot
                    .sublayer(key)
                    .map_or_else(|| key.to_string(), |s| s.name.clone()),
                None => provider_key.map_or_else(String::new, ToString::to_string),
            },
        },
    };
    let evidence = match identity.category {
        OwnerCategory::Rewall => vec![Evidence::OwnProvider],
        OwnerCategory::RewallTests => vec![Evidence::TestObjects],
        _ => gather(&identity, snapshot, provider, probe),
    };
    OwnerStatus {
        name,
        category: identity.category,
        kind: identity.kind,
        identified_by: identity.source,
        state: decide(&evidence),
        evidence,
    }
}

/// Las pruebas de un dueño que no es ReWALL, de más a menos fiables.
fn gather(
    identity: &Identity,
    snapshot: &WfpSnapshot,
    provider: Option<&Provider>,
    probe: &dyn SystemProbe,
) -> Vec<Evidence> {
    let mut evidence = Vec::new();

    // 1. El servicio que declaró el proveedor (en el Firewall de Windows, `mpssvc`).
    let declared = provider.and_then(|p| p.service_name.clone()).or_else(|| {
        (identity.category == OwnerCategory::WindowsFirewall).then(|| FIREWALL_SERVICE.to_owned())
    });
    // Los servicios ya mirados, sin mayúsculas ASCII, que el SCM también da por iguales (las
    // Unicode no: auditoría de la fase 1, F-8b8a199a8d).
    let mut checked_services: Vec<String> = Vec::new();
    match declared {
        Some(name) => {
            checked_services.push(name.to_ascii_lowercase());
            evidence.push(match probe.service_state(&name) {
                Ok(state) => Evidence::Service { name, state },
                Err(e) => Evidence::ServiceUnchecked {
                    name,
                    error: e.to_string(),
                },
            });
        }
        None if identity.category == OwnerCategory::Windows => evidence.push(Evidence::BuiltIn),
        None => evidence.push(Evidence::NoServiceDeclared),
    }
    // Lo de Windows es parte del sistema: no hay más que buscar.
    if identity.category != OwnerCategory::ThirdParty {
        return evidence;
    }

    // 2. Sus programas, en las condiciones de sus filtros.
    let mut checked_paths: Vec<String> = Vec::new();
    if let Some(provider) = provider {
        let own = own_programs(snapshot, provider);
        for nt_path in &own.paths {
            let program = check_program(nt_path, &provider.name, probe);
            if let Evidence::Program { path: Some(p), .. } = &program {
                checked_paths.push(p.to_ascii_lowercase());
            }
            evidence.push(program);
        }
        if own.more {
            evidence.push(Evidence::MoreProgramsUnchecked {
                checked: own.paths.len(),
            });
        }
    }

    // 3. "Programas instalados".
    let known_names = identity.known.map_or(&[][..], |k| k.hints.uninstall_names);
    evidence.extend(check_uninstall(
        probe,
        provider.map(|p| p.name.as_str()),
        known_names,
    ));

    // 4. Las pistas de la tabla.
    if let Some(known) = identity.known {
        for &service in known.hints.services {
            if checked_services.contains(&service.to_ascii_lowercase()) {
                continue;
            }
            checked_services.push(service.to_ascii_lowercase());
            evidence.push(match probe.service_state(service) {
                Ok(state) => Evidence::KnownService {
                    name: service.to_owned(),
                    state: Some(state),
                    error: None,
                },
                Err(e) => Evidence::KnownService {
                    name: service.to_owned(),
                    state: None,
                    error: Some(e.to_string()),
                },
            });
        }
        for &(folder, relative) in known.hints.programs {
            if let Some(program) = check_known_program(folder, relative, &checked_paths, probe) {
                if let Evidence::KnownProgram { path, .. } = &program {
                    checked_paths.push(path.to_ascii_lowercase());
                }
                evidence.push(program);
            }
        }
    }
    evidence
}

/// Lo que dice la comprobación de un programa.
enum ProgramCheck {
    Present,
    /// No están ni el programa ni su carpeta.
    StrongMissing,
    /// No está el programa, pero su carpeta sigue o no se sabe.
    WeakMissing,
    Unchecked,
}

fn program_check(exists: Option<bool>, folder_exists: Option<bool>) -> ProgramCheck {
    match (exists, folder_exists) {
        (Some(true), _) => ProgramCheck::Present,
        (Some(false), Some(false)) => ProgramCheck::StrongMissing,
        (Some(false), _) => ProgramCheck::WeakMissing,
        (None, _) => ProgramCheck::Unchecked,
    }
}

/// Decide el estado a partir de las pruebas (las reglas, en la cabecera del módulo).
pub(crate) fn decide(evidence: &[Evidence]) -> InstallState {
    let (mut present, mut service_missing, mut service_unchecked) = (false, false, false);
    // Sus programas, los de sus filtros (`own`) y los de la tabla (`known`), por separado: la
    // tabla solo dice dónde se instala por defecto.
    let (mut own_strong_missing, mut own_weak_missing, mut own_unchecked) = (false, false, false);
    let (mut known_strong_missing, mut known_weak_missing) = (false, false);
    let mut known_service_missing = false;
    for e in evidence {
        match e {
            Evidence::Program {
                exists,
                folder_exists,
                ..
            } => match program_check(*exists, *folder_exists) {
                ProgramCheck::Present => present = true,
                ProgramCheck::StrongMissing => own_strong_missing = true,
                ProgramCheck::WeakMissing => own_weak_missing = true,
                ProgramCheck::Unchecked => own_unchecked = true,
            },
            // Los que el tope dejó sin mirar cuentan como sin comprobar.
            Evidence::MoreProgramsUnchecked { .. } => own_unchecked = true,
            Evidence::KnownProgram {
                exists,
                folder_exists,
                ..
            } => match program_check(*exists, *folder_exists) {
                ProgramCheck::Present => present = true,
                ProgramCheck::StrongMissing => known_strong_missing = true,
                ProgramCheck::WeakMissing => known_weak_missing = true,
                ProgramCheck::Unchecked => {}
            },
            Evidence::OwnProvider
            | Evidence::TestObjects
            | Evidence::BuiltIn
            | Evidence::UninstallEntry { .. }
            | Evidence::Service {
                state: ServiceState::Present { .. },
                ..
            }
            | Evidence::KnownService {
                state: Some(ServiceState::Present { .. }),
                ..
            } => present = true,
            Evidence::Service {
                state: ServiceState::Missing,
                ..
            } => service_missing = true,
            Evidence::ServiceUnchecked { .. } => service_unchecked = true,
            Evidence::KnownService {
                state: Some(ServiceState::Missing),
                ..
            } => known_service_missing = true,
            Evidence::NoServiceDeclared
            | Evidence::NoUninstallEntry
            | Evidence::UninstallUnchecked { .. }
            | Evidence::KnownService { state: None, .. } => {}
        }
    }
    // Si un programa suyo quedó sin comprobar, puede seguir donde dicen sus filtros: que falte
    // en la ubicación de la tabla no cuenta.
    let known_counts = !own_unchecked;
    let strong_missing = own_strong_missing || (known_counts && known_strong_missing);
    let weak_missing = own_weak_missing || (known_counts && known_weak_missing);
    if present {
        InstallState::Installed
    } else if service_missing || (strong_missing && !service_unchecked && !own_unchecked) {
        InstallState::NotInstalled
    } else if strong_missing || weak_missing || known_service_missing {
        InstallState::ProbablyNotInstalled
    } else {
        InstallState::Unknown
    }
}

/// Texto normalizado para comparar nombres: minúsculas y solo letras y números.
fn normalize(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

/// Un texto de fuera, apto para citarlo en una línea: sin caracteres de control ni de dirección
/// del texto ([`display_text`]) y como mucho [`MAX_QUOTED_CHARS`] caracteres.
fn quoted(text: &str) -> String {
    let clean = display_text(text);
    let clean = clean.trim();
    if clean.chars().count() > MAX_QUOTED_CHARS {
        let cut: String = clean.chars().take(MAX_QUOTED_CHARS - 1).collect();
        format!("{cut}…")
    } else {
        clean.to_owned()
    }
}

/// Los programas de los filtros del proveedor que parecen suyos.
struct OwnPrograms {
    /// Rutas NT, sin repetir y como mucho [`MAX_OWN_PROGRAMS`].
    paths: Vec<String>,
    /// `true` si sus filtros nombran más, que se quedan sin comprobar.
    more: bool,
}

/// Rutas NT de las condiciones `ALE_APP_ID` de los filtros del proveedor que parecen suyas,
/// sin repetir y como mucho [`MAX_OWN_PROGRAMS`], y si quedan más sin mirar.
fn own_programs(snapshot: &WfpSnapshot, provider: &Provider) -> OwnPrograms {
    let mut found = OwnPrograms {
        paths: Vec::new(),
        more: false,
    };
    let name = normalize(&provider.name);
    if name.chars().count() < MIN_NAME_LEN {
        return found;
    }
    let mut paths = BTreeSet::new();
    // Solo sus filtros, con el índice de la foto (auditoría de la fase 1, F-9fc9003852).
    let conditions = snapshot
        .filters_of_provider(&provider.key)
        .flat_map(|f| f.conditions.iter())
        .filter(|c| c.field == wk::FWPM_CONDITION_ALE_APP_ID);
    for condition in conditions {
        let Some(path) = condition.value.blob_as_utf16() else {
            continue;
        };
        // Solo las ASCII: con la minúscula Unicode del signo Kelvin o de la `İ` se buscaría otro
        // archivo, y el dueño saldría "no instalado" (variante de X-e45e7450ad, prompt 14d).
        let path = path.to_ascii_lowercase();
        if matching_folder(&path, &name).is_none() && !exe_matches(&path, &name) {
            continue;
        }
        // Lleno el tope, el primer programa nuevo dice que hay más sin mirar: que falten los
        // que se miraron no prueba que el dueño no esté (auditoría de la fase 1, F-e4eea91b07).
        if paths.len() == MAX_OWN_PROGRAMS {
            if !paths.contains(&path) {
                found.more = true;
                break;
            }
            continue;
        }
        paths.insert(path);
    }
    found.paths = paths.into_iter().collect();
    found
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

/// Busca en "Programas instalados" las entradas que se parecen al dueño: su nombre contiene uno
/// de los nombres de la tabla o el del proveedor, o su editor contiene el del proveedor.
fn check_uninstall(
    probe: &dyn SystemProbe,
    provider_name: Option<&str>,
    known_names: &[&str],
) -> Vec<Evidence> {
    let long_enough = |n: &String| n.chars().count() >= MIN_NAME_LEN;
    let provider_name = provider_name.map(normalize).filter(long_enough);
    let known: Vec<String> = known_names
        .iter()
        .map(|n| normalize(n))
        .filter(long_enough)
        .collect();
    if provider_name.is_none() && known.is_empty() {
        return Vec::new();
    }
    let entries = match probe.uninstall_entries() {
        Ok(entries) => entries,
        Err(e) => {
            return vec![Evidence::UninstallUnchecked {
                error: e.to_string(),
            }];
        }
    };
    let mut found = Vec::new();
    for entry in &entries {
        if let Some(matched_by) = uninstall_match(entry, provider_name.as_deref(), &known) {
            found.push(Evidence::UninstallEntry {
                display_name: quoted(&entry.display_name),
                publisher: entry.publisher.as_deref().map(quoted),
                version: entry.display_version.as_deref().map(quoted),
                matched_by,
            });
            if found.len() == MAX_UNINSTALL_MATCHES {
                break;
            }
        }
    }
    if found.is_empty() {
        found.push(Evidence::NoUninstallEntry);
    }
    found
}

fn uninstall_match(
    entry: &UninstallEntry,
    provider_name: Option<&str>,
    known: &[String],
) -> Option<UninstallMatch> {
    let display = normalize(&entry.display_name);
    if known.iter().any(|k| display.contains(k.as_str())) {
        return Some(UninstallMatch::Known);
    }
    let name = provider_name?;
    if display.contains(name) {
        Some(UninstallMatch::Name)
    } else if entry
        .publisher
        .as_deref()
        .is_some_and(|p| normalize(p).contains(name))
    {
        Some(UninstallMatch::Publisher)
    } else {
        None
    }
}

/// Comprueba el programa de una pista de la tabla (`(ProgramFiles, r"amwall\amwall.exe")`) y
/// su carpeta. `None` si esa carpeta del sistema no existe en este equipo o si la ruta ya se
/// comprobó como programa del proveedor.
fn check_known_program(
    folder: KnownFolder,
    relative: &str,
    checked_paths: &[String],
    probe: &dyn SystemProbe,
) -> Option<Evidence> {
    let base = match probe.known_folder(folder) {
        Ok(Some(base)) => base,
        Ok(None) => return None,
        Err(e) => {
            return Some(Evidence::KnownProgram {
                path: format!(r"%{}%\{relative}", folder.env_name()),
                exists: None,
                folder: None,
                folder_exists: None,
                error: Some(e.to_string()),
            });
        }
    };
    let base = base.to_string_lossy();
    let base = base.trim_end_matches('\\');
    let path = format!(r"{base}\{relative}");
    if checked_paths.contains(&path.to_ascii_lowercase()) {
        return None;
    }
    let mut error = None;
    let exists = match probe.file_exists(Path::new(&path)) {
        Ok(e) => Some(e),
        Err(e) => {
            error = Some(e.to_string());
            None
        }
    };
    let (mut dir, mut folder_exists) = (None, None);
    if let Some((relative_dir, _)) = relative.rsplit_once('\\') {
        let d = format!(r"{base}\{relative_dir}");
        match probe.file_exists(Path::new(&d)) {
            Ok(e) => folder_exists = Some(e),
            Err(e) => error = Some(e.to_string()),
        }
        dir = Some(d);
    }
    Some(Evidence::KnownProgram {
        path,
        exists,
        folder: dir,
        folder_exists,
        error,
    })
}

// ---------------------------------------------------------------------------------------------
// Texto
// ---------------------------------------------------------------------------------------------

fn service_phrase(name: &str, state: ServiceState, declared: bool) -> String {
    match state {
        ServiceState::Missing if declared => format!("su servicio «{name}» ya no existe"),
        ServiceState::Missing => format!("no existe su servicio «{name}»"),
        ServiceState::Present {
            start_type: StartType::Disabled,
            ..
        } => format!("su servicio «{name}» existe, pero está deshabilitado"),
        ServiceState::Present { running: true, .. } => {
            format!("su servicio «{name}» está en marcha")
        }
        ServiceState::Present { .. } => format!("su servicio «{name}» existe, aunque está parado"),
    }
}

fn program_phrase(exists: Option<bool>, folder_exists: Option<bool>, path: &str) -> String {
    match (exists, folder_exists) {
        (Some(true), _) => format!("su programa sigue en {path}"),
        (Some(false), Some(false)) => "su carpeta ya no existe".to_owned(),
        (Some(false), Some(true)) => "su programa ya no está, aunque su carpeta sigue".to_owned(),
        (Some(false), None) => "su programa ya no está".to_owned(),
        (None, _) => "no se pudo comprobar su programa".to_owned(),
    }
}

/// Frase corta de una prueba, para el texto ("no tiene servicio", "su carpeta ya no existe").
pub(crate) fn evidence_phrase(evidence: &Evidence) -> Option<String> {
    Some(match evidence {
        Evidence::OwnProvider | Evidence::BuiltIn | Evidence::TestObjects => return None,
        Evidence::NoServiceDeclared => "no tiene servicio".to_owned(),
        Evidence::Service { name, state } => service_phrase(name, *state, true),
        Evidence::ServiceUnchecked { name, .. }
        | Evidence::KnownService {
            name, state: None, ..
        } => {
            format!("no se pudo comprobar su servicio «{name}»")
        }
        Evidence::KnownService {
            name,
            state: Some(state),
            ..
        } => service_phrase(name, *state, false),
        Evidence::Program {
            exists,
            folder_exists,
            path,
            nt_path,
            ..
        } => program_phrase(*exists, *folder_exists, path.as_deref().unwrap_or(nt_path)),
        Evidence::MoreProgramsUnchecked { checked } => {
            format!(
                "no se pudo comprobar todo porque sus filtros nombran más de {checked} programas suyos"
            )
        }
        Evidence::KnownProgram {
            exists,
            folder_exists,
            path,
            ..
        } => program_phrase(*exists, *folder_exists, path),
        Evidence::UninstallEntry { display_name, .. } => {
            format!("aparece entre los programas instalados como «{display_name}»")
        }
        Evidence::NoUninstallEntry => "no aparece entre los programas instalados".to_owned(),
        Evidence::UninstallUnchecked { .. } => {
            "no se pudo consultar la lista de programas instalados".to_owned()
        }
    })
}
