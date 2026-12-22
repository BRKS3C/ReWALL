//! Tabla de proveedores y subcapas conocidos de WFP (paso 6 de "Pasos para explicar un evento"
//! en `PLANS.md`): de quién es un GUID, de qué categoría y dónde buscar su producto para saber
//! si sigue instalado (paso 7).
//!
//! Son datos en código. De dónde sale cada grupo:
//!
//! - **Microsoft**: los proveedores y subcapas de `netsh wfp show state` de este PC (Windows 11,
//!   2026-12-19) y del fixture del caso amwall. Los de `fwpmu.h` usan su constante de
//!   [`rewall_model::wellknown`]; los demás, el GUID que da Windows.
//! - **simplewall** y **amwall**: `SKILLS.md` ("simplewall: quitar sus filtros") y el fixture
//!   (`tests/fixtures/README.md`).
//! - **ReWALL** y **sus tests**: los cuatro GUID fijos de `CLAUDE.md`.
//!
//! Cómo añadir una entrada: `SKILLS.md`, "Tabla de proveedores conocidos".

use rewall_model::identity::{REWALL_PROVIDER, REWALL_SUBLAYER, TEST_PROVIDER, TEST_SUBLAYER};
use rewall_model::{Guid, KnownFolder, wellknown as wk};
use serde::{Deserialize, Serialize};

/// Qué es el dueño de un proveedor o una subcapa conocidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownCategory {
    /// El Firewall de Windows (servicio `mpssvc`).
    WindowsFirewall,
    /// Otro componente de Windows.
    Windows,
    /// Un cortafuegos de otro fabricante.
    Firewall,
    Vpn,
    Antivirus,
    Rewall,
    /// Los tests de ReWALL: solo crean objetos en sesiones dinámicas (`tests/README.md`).
    RewallTests,
}

/// Si la clave es la de un proveedor o la de una subcapa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownObjectKind {
    Provider,
    SubLayer,
}

/// El nombre legible de un objeto de la tabla. El texto, en cada idioma, en `texts/owner.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownName {
    WindowsFirewall,
    FirewallServicesAndQuarantine,
    FirewallServices,
    FirewallQuarantine,
    FirewallEnterpriseData,
    FirewallTenantRestrictions,
    FirewallAppIsolation,
    FirewallIpsec,
    WindowsIke,
    WindowsIpsecPolicyAgent,
    WindowsIpsecDosProtection,
    WindowsTcpChimney,
    WindowsTcpTemplates,
    WindowsTeredoFirewall,
    WindowsEdgeTraversal,
    WindowsNetworkDataUsage,
    Inspection,
    Teredo,
    TeredoAuthorization,
    TcpChimney,
    TcpTemplates,
    IpsecSecurityRealm,
    SecureSockets,
    LegacyIpsec,
    Universal,
    IpsecDosProtection,
    IpsecForwardTunnel,
    IpsecTunnel,
    RpcAudit,
    Simplewall,
    Amwall,
    Rewall,
    RewallTests,
}

impl KnownName {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 33] = [
        Self::WindowsFirewall,
        Self::FirewallServicesAndQuarantine,
        Self::FirewallServices,
        Self::FirewallQuarantine,
        Self::FirewallEnterpriseData,
        Self::FirewallTenantRestrictions,
        Self::FirewallAppIsolation,
        Self::FirewallIpsec,
        Self::WindowsIke,
        Self::WindowsIpsecPolicyAgent,
        Self::WindowsIpsecDosProtection,
        Self::WindowsTcpChimney,
        Self::WindowsTcpTemplates,
        Self::WindowsTeredoFirewall,
        Self::WindowsEdgeTraversal,
        Self::WindowsNetworkDataUsage,
        Self::Inspection,
        Self::Teredo,
        Self::TeredoAuthorization,
        Self::TcpChimney,
        Self::TcpTemplates,
        Self::IpsecSecurityRealm,
        Self::SecureSockets,
        Self::LegacyIpsec,
        Self::Universal,
        Self::IpsecDosProtection,
        Self::IpsecForwardTunnel,
        Self::IpsecTunnel,
        Self::RpcAudit,
        Self::Simplewall,
        Self::Amwall,
        Self::Rewall,
        Self::RewallTests,
    ];
}

/// Dónde buscar un producto para saber si sigue instalado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstallHints {
    /// Servicios de Windows que instala.
    pub services: &'static [&'static str],
    /// Su programa, dentro de una carpeta del sistema: `(ProgramFiles, r"amwall\amwall.exe")`.
    pub programs: &'static [(KnownFolder, &'static str)],
    /// Cómo aparece en "Programas instalados": casa con un `DisplayName` que, sin mayúsculas
    /// ni signos, contenga este texto.
    pub uninstall_names: &'static [&'static str],
}

impl InstallHints {
    /// Sin pistas.
    pub const NONE: Self = Self {
        services: &[],
        programs: &[],
        uninstall_names: &[],
    };
}

/// Un proveedor o una subcapa conocidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownObject {
    pub key: Guid,
    pub object: KnownObjectKind,
    pub name: KnownName,
    pub category: KnownCategory,
    pub hints: InstallHints,
}

/// Todas las entradas de la tabla.
pub fn known_objects() -> &'static [KnownObject] {
    KNOWN
}

/// El proveedor conocido con esa clave.
pub fn known_provider(key: Guid) -> Option<&'static KnownObject> {
    find(key, KnownObjectKind::Provider)
}

/// La subcapa conocida con esa clave.
pub fn known_sublayer(key: Guid) -> Option<&'static KnownObject> {
    find(key, KnownObjectKind::SubLayer)
}

fn find(key: Guid, object: KnownObjectKind) -> Option<&'static KnownObject> {
    KNOWN.iter().find(|k| k.key == key && k.object == object)
}

/// Un proveedor de Windows cuyo GUID **cambia en cada arranque**, así que no se puede buscar
/// por la clave. Se reconoce por su nombre y su descripción exactos (Windows no los traduce),
/// y solo si además no declara servicio, no es el proveedor de ninguna subcapa y todos sus
/// filtros están en [`Self::sublayer`], una subcapa de Windows de GUID fijo. Lo comprueba
/// `owner.rs`; si algo no cuadra, es de otro programa, como cualquier otro.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolatileProvider {
    /// `displayData.name`, exacto.
    pub name: &'static str,
    /// `displayData.description`, exacta.
    pub description: &'static str,
    /// La subcapa de Windows en la que están todos sus filtros.
    pub sublayer: Guid,
    /// Lo que se dice de él: nombre legible y categoría (la clave es la última que se le vio).
    pub entry: KnownObject,
}

/// Los proveedores de Windows de GUID cambiante.
pub fn known_volatile_providers() -> &'static [VolatileProvider] {
    VOLATILE
}

/// El proveedor de GUID cambiante con ese nombre y esa descripción exactos.
pub fn known_volatile_provider(name: &str, description: &str) -> Option<&'static VolatileProvider> {
    VOLATILE
        .iter()
        .find(|v| v.name == name && v.description == description)
}

// ---------------------------------------------------------------------------------------------
// Datos
// ---------------------------------------------------------------------------------------------

const MPSSVC: InstallHints = InstallHints {
    services: &["mpssvc"],
    programs: &[],
    uninstall_names: &[],
};

const SIMPLEWALL: InstallHints = InstallHints {
    services: &[],
    programs: &[
        (KnownFolder::ProgramFiles, r"simplewall\simplewall.exe"),
        (KnownFolder::ProgramFilesX86, r"simplewall\simplewall.exe"),
    ],
    uninstall_names: &["simplewall"],
};

/// amwall se instalaba en `C:\Program Files\amwall` (su propio «Allow amwall.exe» del fixture).
const AMWALL: InstallHints = InstallHints {
    services: &[],
    programs: &[(KnownFolder::ProgramFiles, r"amwall\amwall.exe")],
    uninstall_names: &["amwall"],
};

const fn provider(
    key: Guid,
    name: KnownName,
    category: KnownCategory,
    hints: InstallHints,
) -> KnownObject {
    KnownObject {
        key,
        object: KnownObjectKind::Provider,
        name,
        category,
        hints,
    }
}

const fn sublayer(
    key: Guid,
    name: KnownName,
    category: KnownCategory,
    hints: InstallHints,
) -> KnownObject {
    KnownObject {
        key,
        object: KnownObjectKind::SubLayer,
        name,
        category,
        hints,
    }
}

use InstallHints as H;
use KnownCategory::{Firewall, Rewall, RewallTests, Windows, WindowsFirewall};
use KnownName as Name;

const KNOWN: &[KnownObject] = &[
    // --- Microsoft: proveedores -------------------------------------------------------------
    provider(
        wk::FWPM_PROVIDER_MPSSVC_WF,
        Name::WindowsFirewall,
        WindowsFirewall,
        MPSSVC,
    ),
    provider(
        wk::FWPM_PROVIDER_MPSSVC_WSH,
        Name::FirewallServicesAndQuarantine,
        WindowsFirewall,
        MPSSVC,
    ),
    provider(
        wk::FWPM_PROVIDER_MPSSVC_EDP,
        Name::FirewallEnterpriseData,
        WindowsFirewall,
        MPSSVC,
    ),
    provider(
        wk::FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS,
        Name::FirewallTenantRestrictions,
        WindowsFirewall,
        MPSSVC,
    ),
    provider(
        wk::FWPM_PROVIDER_MPSSVC_APP_ISOLATION,
        Name::FirewallAppIsolation,
        WindowsFirewall,
        MPSSVC,
    ),
    // "Proveedor de Microsoft Windows Defender Firewall IPsec", servicio `MPSSVC`.
    provider(
        Guid::from_u128(0x1bebc969_61a5_4732_a177_847a0817862a),
        Name::FirewallIpsec,
        WindowsFirewall,
        MPSSVC,
    ),
    provider(
        wk::FWPM_PROVIDER_IKEEXT,
        Name::WindowsIke,
        Windows,
        H {
            services: &["IKEEXT"],
            ..H::NONE
        },
    ),
    // "Agente de directiva IPsec de Microsoft Windows", servicio `Policyagent`.
    provider(
        Guid::from_u128(0xaa6a7d87_7f8f_4d2a_be53_fda555cd5fe3),
        Name::WindowsIpsecPolicyAgent,
        Windows,
        H {
            services: &["PolicyAgent"],
            ..H::NONE
        },
    ),
    provider(
        wk::FWPM_PROVIDER_IPSEC_DOSP_CONFIG,
        Name::WindowsIpsecDosProtection,
        Windows,
        H::NONE,
    ),
    provider(
        wk::FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD,
        Name::WindowsTcpChimney,
        Windows,
        H::NONE,
    ),
    provider(
        wk::FWPM_PROVIDER_TCP_TEMPLATES,
        Name::WindowsTcpTemplates,
        Windows,
        H::NONE,
    ),
    // "Microsoft Windows Teredo firewall provider".
    provider(
        Guid::from_u128(0x893a4f22_9bba_49b7_8c66_3d40929c8fd5),
        Name::WindowsTeredoFirewall,
        Windows,
        H::NONE,
    ),
    // "Microsoft Windows edge traversal socket option authorization provider". Su GUID cambia
    // en cada arranque: el fixture del 2026-12-18 trae el primero y este PC, el 2026-12-19, el
    // segundo. Con cualquier otro lo reconoce `VOLATILE`, más abajo.
    provider(
        Guid::from_u128(0x18fd6e34_ab71_460c_95a9_98722f623a20),
        Name::WindowsEdgeTraversal,
        Windows,
        H::NONE,
    ),
    provider(
        Guid::from_u128(0x301856d8_52a7_49a6_ba11_2275f2d00e23),
        Name::WindowsEdgeTraversal,
        Windows,
        H::NONE,
    ),
    // "Windows Network Data Usage (NDU) Provider", servicio `NDU`.
    provider(
        Guid::from_u128(0x8e44982a_f477_11df_85ce_78e7d1810190),
        Name::WindowsNetworkDataUsage,
        Windows,
        H {
            services: &["Ndu"],
            ..H::NONE
        },
    ),
    // --- Microsoft: subcapas ----------------------------------------------------------------
    sublayer(
        wk::FWPM_SUBLAYER_MPSSVC_WF,
        Name::WindowsFirewall,
        WindowsFirewall,
        MPSSVC,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_MPSSVC_WSH,
        Name::FirewallServices,
        WindowsFirewall,
        MPSSVC,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_MPSSVC_QUARANTINE,
        Name::FirewallQuarantine,
        WindowsFirewall,
        MPSSVC,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_MPSSVC_EDP,
        Name::FirewallEnterpriseData,
        WindowsFirewall,
        MPSSVC,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_MPSSVC_TENANT_RESTRICTIONS,
        Name::FirewallTenantRestrictions,
        WindowsFirewall,
        MPSSVC,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_MPSSVC_APP_ISOLATION,
        Name::FirewallAppIsolation,
        WindowsFirewall,
        MPSSVC,
    ),
    // Del proveedor "Microsoft Windows Defender Firewall IPsec", peso 40961.
    sublayer(
        Guid::from_u128(0x9ba30013_c84e_47e5_ac6e_1e1aed72fa69),
        Name::FirewallIpsec,
        WindowsFirewall,
        MPSSVC,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_INSPECTION,
        Name::Inspection,
        Windows,
        H::NONE,
    ),
    sublayer(wk::FWPM_SUBLAYER_TEREDO, Name::Teredo, Windows, H::NONE),
    // "Edge traversal Teredo Authorization Sublayer", peso 8.
    sublayer(
        EDGE_TRAVERSAL_SUBLAYER,
        Name::TeredoAuthorization,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_TCP_CHIMNEY_OFFLOAD,
        Name::TcpChimney,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_TCP_TEMPLATES,
        Name::TcpTemplates,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_IPSEC_SECURITY_REALM,
        Name::IpsecSecurityRealm,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_SECURE_SOCKET,
        Name::SecureSockets,
        Windows,
        H::NONE,
    ),
    sublayer(wk::FWPM_SUBLAYER_LIPS, Name::LegacyIpsec, Windows, H::NONE),
    sublayer(
        wk::FWPM_SUBLAYER_UNIVERSAL,
        Name::Universal,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_IPSEC_DOSP,
        Name::IpsecDosProtection,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_IPSEC_FORWARD_OUTBOUND_TUNNEL,
        Name::IpsecForwardTunnel,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_IPSEC_TUNNEL,
        Name::IpsecTunnel,
        Windows,
        H::NONE,
    ),
    sublayer(
        wk::FWPM_SUBLAYER_RPC_AUDIT,
        Name::RpcAudit,
        Windows,
        H::NONE,
    ),
    // --- Otros cortafuegos ------------------------------------------------------------------
    provider(
        Guid::from_u128(0xb0d553e2_c6a0_4a9a_aeb8_c7524838d62f),
        Name::Simplewall,
        Firewall,
        SIMPLEWALL,
    ),
    sublayer(
        Guid::from_u128(0x9fee6f59_b951_4f9a_b52f_133dcf7a4279),
        Name::Simplewall,
        Firewall,
        SIMPLEWALL,
    ),
    provider(
        Guid::from_u128(0xc6d7462a_f26f_4f18_9f35_5ed442a6d98e),
        Name::Amwall,
        Firewall,
        AMWALL,
    ),
    sublayer(
        Guid::from_u128(0xaf715b16_1777_40d4_a7ca_3ed388fa5201),
        Name::Amwall,
        Firewall,
        AMWALL,
    ),
    // --- ReWALL y sus tests (CLAUDE.md) -----------------------------------------------------
    provider(REWALL_PROVIDER, Name::Rewall, Rewall, H::NONE),
    sublayer(REWALL_SUBLAYER, Name::Rewall, Rewall, H::NONE),
    provider(TEST_PROVIDER, Name::RewallTests, RewallTests, H::NONE),
    sublayer(TEST_SUBLAYER, Name::RewallTests, RewallTests, H::NONE),
];

/// "Edge traversal Teredo Authorization Sublayer" (peso 8): la subcapa, de GUID fijo, en la que
/// pone sus filtros el proveedor de autorización de edge traversal.
const EDGE_TRAVERSAL_SUBLAYER: Guid = Guid::from_u128(0x7b6b11f6_cbb5_433c_ae06_6a4f0076e49e);

/// Proveedores de Windows de GUID cambiante (`SKILLS.md`, "Tabla de proveedores conocidos").
const VOLATILE: &[VolatileProvider] = &[
    // "Microsoft Windows edge traversal socket option authorization provider", sin servicio y
    // con un filtro («Teredo socket option opt out block filter») en la subcapa de edge
    // traversal: `18fd6e34…` en el fixture del 2026-12-18, `301856d8…` el 2026-12-19 y
    // `0170acd2…` el 2026-12-20, en este PC.
    VolatileProvider {
        name: "Microsoft Corporation",
        description: "Microsoft Windows edge traversal socket option authorization provider",
        sublayer: EDGE_TRAVERSAL_SUBLAYER,
        entry: provider(
            Guid::from_u128(0x0170acd2_82c8_4e2d_8fa0_0f14dd2fc348),
            Name::WindowsEdgeTraversal,
            Windows,
            H::NONE,
        ),
    },
];

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use rewall_model::Lang;

    use super::*;

    #[test]
    fn no_hay_claves_repetidas() {
        let mut seen = HashSet::new();
        for k in KNOWN {
            assert!(seen.insert((k.key, k.object)), "{} repetida", k.key);
        }
    }

    #[test]
    fn los_proveedores_y_subcapas_de_microsoft_de_este_pc_estan() {
        // Los 14 proveedores y las 20 subcapas de Microsoft que dio `netsh wfp show state` en
        // este PC el 2026-12-19 (prompt 09).
        let providers = [
            wk::FWPM_PROVIDER_IKEEXT,
            Guid::from_u128(0xaa6a7d87_7f8f_4d2a_be53_fda555cd5fe3),
            wk::FWPM_PROVIDER_TCP_CHIMNEY_OFFLOAD,
            wk::FWPM_PROVIDER_MPSSVC_APP_ISOLATION,
            wk::FWPM_PROVIDER_MPSSVC_WSH,
            wk::FWPM_PROVIDER_MPSSVC_EDP,
            Guid::from_u128(0x893a4f22_9bba_49b7_8c66_3d40929c8fd5),
            wk::FWPM_PROVIDER_MPSSVC_WF,
            Guid::from_u128(0x301856d8_52a7_49a6_ba11_2275f2d00e23),
            wk::FWPM_PROVIDER_IPSEC_DOSP_CONFIG,
            wk::FWPM_PROVIDER_TCP_TEMPLATES,
            wk::FWPM_PROVIDER_MPSSVC_TENANT_RESTRICTIONS,
            Guid::from_u128(0x1bebc969_61a5_4732_a177_847a0817862a),
            Guid::from_u128(0x8e44982a_f477_11df_85ce_78e7d1810190),
        ];
        for key in providers {
            let k = known_provider(key).unwrap_or_else(|| panic!("falta el proveedor {key}"));
            assert!(
                matches!(k.category, Windows | WindowsFirewall),
                "{key}: {:?}",
                k.category
            );
        }
        let sublayers = [
            wk::FWPM_SUBLAYER_INSPECTION,
            wk::FWPM_SUBLAYER_TEREDO,
            wk::FWPM_SUBLAYER_MPSSVC_WF,
            wk::FWPM_SUBLAYER_MPSSVC_WSH,
            wk::FWPM_SUBLAYER_MPSSVC_QUARANTINE,
            wk::FWPM_SUBLAYER_MPSSVC_EDP,
            wk::FWPM_SUBLAYER_MPSSVC_TENANT_RESTRICTIONS,
            wk::FWPM_SUBLAYER_MPSSVC_APP_ISOLATION,
            Guid::from_u128(0x7b6b11f6_cbb5_433c_ae06_6a4f0076e49e),
            wk::FWPM_SUBLAYER_TCP_CHIMNEY_OFFLOAD,
            wk::FWPM_SUBLAYER_TCP_TEMPLATES,
            wk::FWPM_SUBLAYER_IPSEC_SECURITY_REALM,
            wk::FWPM_SUBLAYER_SECURE_SOCKET,
            wk::FWPM_SUBLAYER_LIPS,
            wk::FWPM_SUBLAYER_UNIVERSAL,
            wk::FWPM_SUBLAYER_IPSEC_DOSP,
            wk::FWPM_SUBLAYER_IPSEC_FORWARD_OUTBOUND_TUNNEL,
            wk::FWPM_SUBLAYER_IPSEC_TUNNEL,
            Guid::from_u128(0x9ba30013_c84e_47e5_ac6e_1e1aed72fa69),
            wk::FWPM_SUBLAYER_RPC_AUDIT,
        ];
        for key in sublayers {
            let k = known_sublayer(key).unwrap_or_else(|| panic!("falta la subcapa {key}"));
            assert!(
                matches!(k.category, Windows | WindowsFirewall),
                "{key}: {:?}",
                k.category
            );
        }
        // Lo del servicio `mpssvc` es del Firewall de Windows.
        for k in KNOWN {
            if k.hints.services.contains(&"mpssvc") {
                assert_eq!(k.category, WindowsFirewall, "{:?}", k.name);
            }
        }
    }

    #[test]
    fn los_proveedores_de_guid_cambiante_son_de_windows_y_su_subcapa_esta_en_la_tabla() {
        assert!(!VOLATILE.is_empty());
        for v in VOLATILE {
            assert_eq!(v.entry.category, Windows, "{}", v.description);
            assert_eq!(v.entry.object, KnownObjectKind::Provider);
            assert!(!v.name.is_empty() && !v.description.is_empty());
            let sub = known_sublayer(v.sublayer)
                .unwrap_or_else(|| panic!("falta la subcapa {} en la tabla", v.sublayer));
            assert_eq!(sub.category, Windows, "{}", v.description);
            assert_eq!(known_volatile_provider(v.name, v.description), Some(v));
            // Nombre y descripción, exactos: ni otra descripción ni otro nombre valen.
            assert_eq!(known_volatile_provider(v.name, "otra"), None);
            assert_eq!(known_volatile_provider("Acme", v.description), None);
        }
        // El proveedor de edge traversal, con los GUID que se le han visto (SKILLS.md).
        let edge = known_volatile_provider(
            "Microsoft Corporation",
            "Microsoft Windows edge traversal socket option authorization provider",
        )
        .expect("edge traversal");
        assert_eq!(
            edge.entry.name,
            known_provider("{301856d8-52a7-49a6-ba11-2275f2d00e23}".parse().unwrap())
                .unwrap()
                .name
        );
    }

    #[test]
    fn simplewall_amwall_y_los_guid_de_claude_md() {
        // SKILLS.md, "simplewall: quitar sus filtros".
        let simplewall: Guid = "{B0D553E2-C6A0-4A9A-AEB8-C7524838D62F}".parse().unwrap();
        let simplewall_sub: Guid = "{9FEE6F59-B951-4F9A-B52F-133DCF7A4279}".parse().unwrap();
        // tests/fixtures/README.md, "Datos del caso".
        let amwall: Guid = "{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}".parse().unwrap();
        let amwall_sub: Guid = "{af715b16-1777-40d4-a7ca-3ed388fa5201}".parse().unwrap();
        for (key, sub, name) in [
            (simplewall, simplewall_sub, "simplewall"),
            (amwall, amwall_sub, "amwall"),
        ] {
            for k in [known_provider(key).unwrap(), known_sublayer(sub).unwrap()] {
                assert_eq!(k.name.text(Lang::Es), name);
                assert_eq!(k.name.text(Lang::En), name);
                assert_eq!(k.category, Firewall);
                assert!(k.hints.uninstall_names.contains(&name));
                assert!(
                    k.hints
                        .programs
                        .contains(&(KnownFolder::ProgramFiles, &*format!(r"{name}\{name}.exe")))
                );
            }
        }
        // CLAUDE.md, "Seguridad".
        let rewall: Guid = "{f8e9033f-19be-4a90-8429-34183a59d599}".parse().unwrap();
        let rewall_sub: Guid = "{352516a2-27b9-4e09-9d28-1d51f897830e}".parse().unwrap();
        let tests: Guid = "{3d4d005d-b15a-424e-adae-662b52d73c33}".parse().unwrap();
        let tests_sub: Guid = "{eb208613-0b6b-4415-b97c-e7deb022a719}".parse().unwrap();
        assert_eq!(known_provider(rewall).unwrap().category, Rewall);
        assert_eq!(known_sublayer(rewall_sub).unwrap().category, Rewall);
        assert_eq!(known_provider(tests).unwrap().category, RewallTests);
        assert_eq!(known_sublayer(tests_sub).unwrap().category, RewallTests);
        // Un proveedor no se busca entre las subcapas.
        assert_eq!(known_sublayer(rewall), None);
        assert_eq!(known_provider(rewall_sub), None);
    }
}
