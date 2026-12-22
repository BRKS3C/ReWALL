//! El dueño de un filtro: su nombre, qué es y las pruebas de si sigue instalado.

use rewall_model::{Lang, ServiceState, StartType, tr};

use super::join;
use crate::diagnosis::{
    CategorySource, Evidence, InstallState, OwnerCategory, OwnerName, OwnerStatus, ProductKind,
};
use crate::known::KnownName;

impl KnownName {
    /// El nombre legible.
    pub fn text(self, lang: Lang) -> &'static str {
        match self {
            Self::WindowsFirewall => lang.pick("Firewall de Windows", "Windows Firewall"),
            Self::FirewallServicesAndQuarantine => lang.pick(
                "Firewall de Windows: protección de servicios y cuarentena",
                "Windows Firewall: service hardening and quarantine",
            ),
            Self::FirewallServices => lang.pick(
                "Firewall de Windows: protección de servicios",
                "Windows Firewall: service hardening",
            ),
            Self::FirewallQuarantine => lang.pick(
                "Firewall de Windows: cuarentena",
                "Windows Firewall: quarantine",
            ),
            Self::FirewallEnterpriseData => lang.pick(
                "Firewall de Windows: protección de datos empresariales",
                "Windows Firewall: enterprise data protection",
            ),
            Self::FirewallTenantRestrictions => lang.pick(
                "Firewall de Windows: restricciones de espacio empresarial",
                "Windows Firewall: tenant restrictions",
            ),
            Self::FirewallAppIsolation => lang.pick(
                "Firewall de Windows: aislamiento de aplicaciones",
                "Windows Firewall: app isolation",
            ),
            Self::FirewallIpsec => {
                lang.pick("Firewall de Windows: IPsec", "Windows Firewall: IPsec")
            }
            Self::WindowsIke => lang.pick(
                "IKE y AuthIP de Windows (IKEEXT)",
                "Windows IKE and AuthIP (IKEEXT)",
            ),
            Self::WindowsIpsecPolicyAgent => lang.pick(
                "Agente de directiva IPsec de Windows",
                "Windows IPsec Policy Agent",
            ),
            Self::WindowsIpsecDosProtection => lang.pick(
                "Protección IPsec contra denegación de servicio de Windows",
                "Windows IPsec denial-of-service protection",
            ),
            Self::WindowsTcpChimney => lang.pick(
                "Descarga TCP Chimney de Windows",
                "Windows TCP Chimney offload",
            ),
            Self::WindowsTcpTemplates => {
                lang.pick("Plantillas TCP de Windows", "Windows TCP templates")
            }
            Self::WindowsTeredoFirewall => lang.pick(
                "Cortafuegos de Teredo de Windows",
                "Windows Teredo firewall",
            ),
            Self::WindowsEdgeTraversal => lang.pick(
                "Autorización de cruce seguro del perímetro de Windows",
                "Windows edge traversal authorization",
            ),
            Self::WindowsNetworkDataUsage => lang.pick(
                "Uso de datos de red de Windows (NDU)",
                "Windows network data usage (NDU)",
            ),
            Self::Inspection => lang.pick("Inspección de WFP", "WFP inspection"),
            Self::Teredo => lang.pick(
                "Cruce seguro del perímetro (Teredo)",
                "Edge traversal (Teredo)",
            ),
            Self::TeredoAuthorization => lang.pick(
                "Autorización de Teredo para el cruce seguro del perímetro",
                "Teredo authorization for edge traversal",
            ),
            Self::TcpChimney => lang.pick("Descarga TCP Chimney", "TCP Chimney offload"),
            Self::TcpTemplates => lang.pick("Plantillas TCP", "TCP templates"),
            Self::IpsecSecurityRealm => {
                lang.pick("Dominio de seguridad IPsec", "IPsec security realm")
            }
            Self::SecureSockets => lang.pick("Sockets seguros", "Secure sockets"),
            Self::LegacyIpsec => lang.pick("IPsec heredado", "Legacy IPsec"),
            Self::Universal => lang.pick("Subcapa universal de WFP", "WFP universal sublayer"),
            Self::IpsecDosProtection => lang.pick(
                "Protección IPsec contra denegación de servicio",
                "IPsec denial-of-service protection",
            ),
            Self::IpsecForwardTunnel => lang.pick(
                "Túnel IPsec de reenvío de salida",
                "IPsec outbound forward tunnel",
            ),
            Self::IpsecTunnel => lang.pick("Túnel IPsec", "IPsec tunnel"),
            Self::RpcAudit => lang.pick("Auditoría de RPC", "RPC audit"),
            Self::Simplewall => "simplewall",
            Self::Amwall => "amwall",
            Self::Rewall => "ReWALL",
            Self::RewallTests => lang.pick("tests de ReWALL", "ReWALL tests"),
        }
    }
}

impl OwnerName {
    /// El nombre para el usuario: el de la tabla, traducido, o el que dio el propio dueño.
    pub fn text(&self, lang: Lang) -> &str {
        match self {
            Self::Known(name) => name.text(lang),
            Self::Given(name) => name,
        }
    }
}

/// "del cortafuegos amwall", "del programa de VPN Acme"…, detrás de "el filtro «x», " (en español,
/// siempre en masculino, para que concuerde con "que sigue instalado").
pub(super) fn of_owner(lang: Lang, owner: &OwnerStatus) -> String {
    let name = owner.name.text(lang);
    match owner.kind {
        Some(ProductKind::Firewall) => {
            tr!(lang, "del cortafuegos {name}", "from the firewall {name}")
        }
        Some(ProductKind::Vpn) => {
            tr!(
                lang,
                "del programa de VPN {name}",
                "from the VPN program {name}"
            )
        }
        Some(ProductKind::Antivirus) => {
            tr!(lang, "del antivirus {name}", "from the antivirus {name}")
        }
        Some(ProductKind::Unknown) | None => {
            tr!(lang, "del programa {name}", "from the program {name}")
        }
    }
}

/// Detrás de [`of_owner`].
pub(super) fn state(lang: Lang, state: InstallState) -> &'static str {
    match state {
        InstallState::Installed => lang.pick("que sigue instalado", "which is still installed"),
        InstallState::NotInstalled => lang.pick("que NO está instalado", "which is NOT installed"),
        InstallState::ProbablyNotInstalled => lang.pick(
            "que probablemente ya no está instalado",
            "which is probably no longer installed",
        ),
        InstallState::Unknown => lang.pick(
            "del que no se sabe si sigue instalado",
            "which may or may not still be installed",
        ),
    }
}

/// "amwall: un cortafuegos, por la tabla de proveedores conocidos".
pub(crate) fn owner_line(lang: Lang, owner: &OwnerStatus) -> String {
    let what = match (owner.category, owner.kind) {
        (OwnerCategory::Rewall, _) => "ReWALL",
        (OwnerCategory::RewallTests, _) => lang.pick("los tests de ReWALL", "the ReWALL tests"),
        (OwnerCategory::WindowsFirewall, _) => {
            lang.pick("el Firewall de Windows", "Windows Firewall")
        }
        (OwnerCategory::Windows, _) => lang.pick("un componente de Windows", "a Windows component"),
        (OwnerCategory::ThirdParty, Some(ProductKind::Firewall)) => {
            lang.pick("un cortafuegos", "a firewall")
        }
        (OwnerCategory::ThirdParty, Some(ProductKind::Vpn)) => {
            lang.pick("un programa de VPN", "a VPN program")
        }
        (OwnerCategory::ThirdParty, Some(ProductKind::Antivirus)) => {
            lang.pick("un antivirus", "an antivirus")
        }
        (OwnerCategory::ThirdParty, _) => lang.pick(
            "un programa de otro fabricante",
            "a program from another vendor",
        ),
    };
    let how = match &owner.identified_by {
        CategorySource::Table { key } => tr!(
            lang,
            "por la tabla de proveedores conocidos ({key})",
            "from the table of known providers ({key})"
        ),
        CategorySource::BuiltIn => lang
            .pick(
                "por ser un objeto de Windows",
                "because it is a Windows object",
            )
            .to_owned(),
        CategorySource::Description { sublayer } => tr!(
            lang,
            "por su nombre y su descripción, los de un proveedor de Windows cuyo GUID cambia en \
             cada arranque, y porque todos sus filtros están en su subcapa de Windows ({sublayer})",
            "from its name and description, those of a Windows provider whose GUID changes at \
             every boot, and because all its filters are in its Windows sublayer ({sublayer})"
        ),
        CategorySource::Keyword { word } => tr!(
            lang,
            "por la palabra «{word}» de su nombre",
            "from the word “{word}” in its name"
        ),
        CategorySource::Unknown => lang
            .pick("sin pistas de qué es", "with no clue to what it is")
            .to_owned(),
    };
    format!("{}: {what}, {how}", owner.name.text(lang))
}

/// Las pruebas en una frase, sin repetir: "no tiene servicio y su carpeta ya no existe".
pub(super) fn evidence_text(lang: Lang, owner: &OwnerStatus) -> String {
    let mut phrases: Vec<String> = Vec::new();
    for phrase in owner
        .evidence
        .iter()
        .filter_map(|e| evidence_phrase(lang, e))
    {
        if !phrases.contains(&phrase) {
            phrases.push(phrase);
        }
    }
    join(lang, &phrases)
}

fn service_phrase(lang: Lang, name: &str, state: ServiceState, declared: bool) -> String {
    match state {
        ServiceState::Missing if declared => tr!(
            lang,
            "su servicio «{name}» ya no existe",
            "its service “{name}” no longer exists"
        ),
        ServiceState::Missing => tr!(
            lang,
            "no existe su servicio «{name}»",
            "its service “{name}” does not exist"
        ),
        ServiceState::Present {
            start_type: StartType::Disabled,
            ..
        } => tr!(
            lang,
            "su servicio «{name}» existe, pero está deshabilitado",
            "its service “{name}” exists, but it is disabled"
        ),
        ServiceState::Present { running: true, .. } => tr!(
            lang,
            "su servicio «{name}» está en marcha",
            "its service “{name}” is running"
        ),
        ServiceState::Present { .. } => tr!(
            lang,
            "su servicio «{name}» existe, aunque está parado",
            "its service “{name}” exists, although it is stopped"
        ),
    }
}

fn program_phrase(
    lang: Lang,
    exists: Option<bool>,
    folder_exists: Option<bool>,
    path: &str,
) -> String {
    match (exists, folder_exists) {
        (Some(true), _) => tr!(
            lang,
            "su programa sigue en {path}",
            "its program is still at {path}"
        ),
        (Some(false), Some(false)) => lang
            .pick("su carpeta ya no existe", "its folder no longer exists")
            .to_owned(),
        (Some(false), Some(true)) => lang
            .pick(
                "su programa ya no está, aunque su carpeta sigue",
                "its program is gone, although its folder is still there",
            )
            .to_owned(),
        (Some(false), None) => lang
            .pick("su programa ya no está", "its program is gone")
            .to_owned(),
        (None, _) => lang
            .pick(
                "no se pudo comprobar su programa",
                "its program could not be checked",
            )
            .to_owned(),
    }
}

/// Frase corta de una prueba ("no tiene servicio", "su carpeta ya no existe"). `None` si no se
/// cita.
pub(crate) fn evidence_phrase(lang: Lang, evidence: &Evidence) -> Option<String> {
    Some(match evidence {
        Evidence::OwnProvider | Evidence::BuiltIn | Evidence::TestObjects => return None,
        Evidence::NoServiceDeclared => lang
            .pick("no tiene servicio", "it has no service")
            .to_owned(),
        Evidence::Service { name, state } => service_phrase(lang, name, *state, true),
        Evidence::ServiceUnchecked { name, .. }
        | Evidence::KnownService {
            name, state: None, ..
        } => tr!(
            lang,
            "no se pudo comprobar su servicio «{name}»",
            "its service “{name}” could not be checked"
        ),
        Evidence::KnownService {
            name,
            state: Some(state),
            ..
        } => service_phrase(lang, name, *state, false),
        Evidence::Program {
            exists,
            folder_exists,
            path,
            nt_path,
            ..
        } => program_phrase(
            lang,
            *exists,
            *folder_exists,
            path.as_deref().unwrap_or(nt_path),
        ),
        Evidence::MoreProgramsUnchecked { checked } => tr!(
            lang,
            "no se pudo comprobar todo porque sus filtros nombran más de {checked} programas suyos",
            "not everything could be checked because its filters name more than {checked} programs \
             of its own"
        ),
        Evidence::KnownProgram {
            exists,
            folder_exists,
            path,
            ..
        } => program_phrase(lang, *exists, *folder_exists, path),
        Evidence::UninstallEntry { display_name, .. } => tr!(
            lang,
            "aparece entre los programas instalados como «{display_name}»",
            "it is listed among the installed programs as “{display_name}”"
        ),
        Evidence::NoUninstallEntry => lang
            .pick(
                "no aparece entre los programas instalados",
                "it is not listed among the installed programs",
            )
            .to_owned(),
        Evidence::UninstallUnchecked { .. } => lang
            .pick(
                "no se pudo consultar la lista de programas instalados",
                "the list of installed programs could not be read",
            )
            .to_owned(),
    })
}
