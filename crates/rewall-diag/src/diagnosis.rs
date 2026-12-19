//! `Diagnosis`: lo que ReWALL sabe de un descarte, listo para pintarlo como texto o JSON
//! (`PLANS.md`, "Especificación del diagnóstico" → "Salida").

use std::net::IpAddr;

use rewall_model::{Condition, Direction, Key, ServiceState, UtcTime};
use serde::{Deserialize, Serialize};

/// El diagnóstico de un descarte.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnosis {
    /// El programa que se quedó sin red.
    pub program: Program,
    pub verdict: Verdict,
    /// La conexión descartada, tal como la da el evento.
    pub connection: Option<Connection>,
    /// El `filterId` que trae el evento, también si el filtro ya no está en la foto.
    pub filter_id: Option<u64>,
    /// Paso 1: la capa del descarte.
    pub layer: Option<LayerSummary>,
    /// Paso 2: el filtro que descartó. `None` si ya no está en la foto (caso G).
    pub filter: Option<FilterSummary>,
    /// Paso 3: la subcapa del filtro.
    pub sublayer: Option<SubLayerSummary>,
    /// Paso 4: el proveedor que responde del filtro.
    pub provider: Option<ProviderSummary>,
    /// Paso 5: tipo de bloqueo.
    pub strength: Option<BlockStrength>,
    /// Paso 8: dónde queda la subcapa que bloquea frente a las demás y frente a ReWALL.
    pub arbitration: Option<Arbitration>,
    /// Pasos 6 y 7: quién es el dueño del filtro y si sigue instalado.
    pub owner: Option<OwnerStatus>,
    /// Caso de la tabla del plan (`A`–`H`). `None` si no se puede decidir (por ejemplo, el
    /// evento no es un descarte).
    pub case: Option<Case>,
    /// Paso 10: lo que se puede hacer, de más a menos recomendable.
    pub actions: Vec<Action>,
    /// Observaciones para el usuario, en español.
    pub notes: Vec<String>,
}

/// El programa. El prompt 10 añade su identidad (nombre del producto, editor y firma).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    /// Ruta NT que da WFP (`\device\harddiskvolume2\…`), en minúsculas.
    pub nt_path: Option<String>,
    /// Ruta normal (`C:\…`), si el sistema sabe traducirla.
    pub path: Option<String>,
    /// Nombre del ejecutable (`java.exe`).
    pub exe_name: Option<String>,
    /// SID del paquete, en las apps de la Store.
    pub package_sid: Option<String>,
}

/// Qué le pasa al programa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// El tráfico se descartó.
    Blocked,
    /// No se puede decir (el evento no es un descarte).
    Unknown,
}

/// La conexión descartada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub time: UtcTime,
    pub direction: Option<Direction>,
    /// Protocolo IP: 6 TCP, 17 UDP…
    pub ip_protocol: Option<u8>,
    pub local_addr: Option<IpAddr>,
    pub local_port: Option<u16>,
    pub remote_addr: Option<IpAddr>,
    pub remote_port: Option<u16>,
}

/// La capa del descarte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerSummary {
    pub layer_id: u16,
    pub key: Key,
    /// Nombre corto (`ALE_AUTH_CONNECT_V4`) o, si no se conoce, el que da el sistema.
    pub name: String,
    /// `true` en las capas `*_DISCARD`, que solo ven lo que ya se descartó.
    pub discard: bool,
}

/// El filtro que descartó.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilterSummary {
    pub filter_id: u64,
    pub key: Key,
    pub name: String,
    pub description: String,
    /// Acción (`FWP_ACTION_BLOCK`…).
    pub action: String,
    /// El callout, en las acciones `CALLOUT_*`.
    pub callout_key: Option<Key>,
    /// Flags en texto: `PERSISTENT|CLEAR_ACTION_RIGHT`.
    pub flags: String,
    /// Rango del peso efectivo (sus 4 bits altos).
    pub weight_range: u8,
    pub effective_weight: u64,
    pub persistent: bool,
    pub boot_time: bool,
    pub disabled: bool,
    pub conditions: Vec<Condition>,
}

/// Una subcapa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubLayerSummary {
    pub key: Key,
    pub name: String,
    /// Las subcapas se consultan de más a menos peso.
    pub weight: u16,
    pub provider_key: Option<Key>,
}

/// El proveedor que responde del filtro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSummary {
    pub key: Key,
    pub name: String,
    pub description: String,
    /// Servicio de Windows que dijo tener al registrarse.
    pub service_name: Option<String>,
    pub persistent: bool,
    /// `true` si el filtro no tenía proveedor y se tomó el de su subcapa.
    pub from_sublayer: bool,
}

/// Tipo de bloqueo (paso 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockStrength {
    /// Bloqueo de un filtro: duro. Ninguna subcapa de menos peso puede cambiarlo.
    Hard,
    /// Lo decide un callout (un driver), que puede vetar incluso un permiso duro.
    Callout,
    /// La app de la Store no declara la capacidad de red.
    Capability,
    /// La acción del filtro no es un bloqueo: el descarte lo decidió otra cosa.
    NotABlock,
}

/// Dónde queda la subcapa que bloquea (paso 8). La evaluación de las condiciones y "por qué
/// otros programas sí" son del simulador (prompt 08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arbitration {
    /// Peso de la subcapa que bloquea.
    pub weight: u16,
    /// Subcapas con más peso que tienen filtros activos en la misma capa, de más a menos peso.
    pub heavier: Vec<SubLayerSummary>,
    /// La subcapa de Windows con más peso de la foto (sin contar la que bloquea).
    pub top_windows: Option<SubLayerSummary>,
    /// Peso de la subcapa de ReWALL (decisión D4).
    pub rewall_weight: u16,
    /// ReWALL frente a la subcapa que bloquea.
    pub rewall: RewallPosition,
}

/// La subcapa de ReWALL frente a la que bloquea.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewallPosition {
    /// ReWALL pesa más: un permiso duro suyo gana a un bloqueo de filtro (caso B).
    Above,
    /// Pesan lo mismo: el orden no está definido (caso C).
    Tie,
    /// ReWALL pesa menos: ninguna regla suya puede ganar (caso C).
    Below,
}

/// El dueño del filtro y si sigue instalado (pasos 6 y 7). El prompt 09 añade las entradas de
/// desinstalación y la tabla de proveedores conocidos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerStatus {
    /// Nombre para mostrar: "Firewall de Windows", "ReWALL" o el del proveedor.
    pub name: String,
    pub category: OwnerCategory,
    pub state: InstallState,
    /// Las pruebas, de más a menos fiables.
    pub evidence: Vec<Evidence>,
}

/// Categoría del dueño.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerCategory {
    Rewall,
    WindowsFirewall,
    /// Otro componente de Windows.
    Windows,
    /// Otro programa: cortafuegos, VPN, antivirus o desconocido.
    ThirdParty,
}

/// ¿Sigue instalado el dueño?
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallState {
    Installed,
    NotInstalled,
    ProbablyNotInstalled,
    Unknown,
}

/// Una prueba de si el dueño sigue instalado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    /// Es el proveedor de ReWALL.
    OwnProvider,
    /// Es un componente de Windows.
    BuiltIn,
    /// El proveedor no dijo qué servicio lo registró.
    NoServiceDeclared,
    /// Estado del servicio del proveedor.
    Service { name: String, state: ServiceState },
    /// No se pudo comprobar el servicio.
    ServiceUnchecked { name: String, error: String },
    /// Un programa de sus filtros que parece suyo (su ejecutable o su carpeta se llaman como
    /// el proveedor).
    Program {
        nt_path: String,
        path: Option<String>,
        /// `None` si no se pudo comprobar.
        exists: Option<bool>,
        /// La carpeta que se llama como el proveedor, si la hay.
        folder: Option<String>,
        folder_exists: Option<bool>,
        /// Por qué no se pudo comprobar, si falló.
        error: Option<String>,
    },
}

/// Caso de la tabla de `PLANS.md`, "Casos y lo que ReWALL dice y ofrece". En JSON, su letra.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Case {
    /// A. Firewall de Windows.
    #[serde(rename = "A")]
    WindowsFirewall,
    /// B. Ajeno instalado, por debajo de ReWALL.
    #[serde(rename = "B")]
    ForeignBelow,
    /// C. Ajeno instalado, por encima de ReWALL o empatado con ella. Con pesos de 16 bits y
    /// ReWALL en `0xFFFF` (D4), solo puede ser un empate.
    #[serde(rename = "C")]
    ForeignAboveOrTie,
    /// D. Ajeno huérfano: su dueño ya no está instalado (caso amwall).
    #[serde(rename = "D")]
    Orphan,
    /// E. Lo decide un callout.
    #[serde(rename = "E")]
    Callout,
    /// F. Una regla de ReWALL.
    #[serde(rename = "F")]
    Rewall,
    /// G. El filtro ya no existe.
    #[serde(rename = "G")]
    FilterGone,
    /// H. Capacidades de una app de la Store.
    #[serde(rename = "H")]
    Capability,
}

impl Case {
    pub fn letter(self) -> char {
        match self {
            Self::WindowsFirewall => 'A',
            Self::ForeignBelow => 'B',
            Self::ForeignAboveOrTie => 'C',
            Self::Orphan => 'D',
            Self::Callout => 'E',
            Self::Rewall => 'F',
            Self::FilterGone => 'G',
            Self::Capability => 'H',
        }
    }
}

/// Algo que se puede hacer (paso 10). Lo que cambia WFP llega en la fase que dice
/// [`Action::phase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Action {
    /// Borrar todo lo del proveedor: sus filtros, sus subcapas y el proveedor, con copia previa.
    DeleteProviderObjects {
        provider_key: Key,
        provider_name: String,
        filters: usize,
        sublayers: usize,
    },
    /// Borrar solo el filtro que bloquea, con copia previa.
    DeleteFilter {
        filter_id: u64,
        filter_key: Key,
        filter_name: String,
    },
    /// Dar paso al programa con un permiso duro en la subcapa de ReWALL.
    HardPermit {
        app_id: String,
        /// Lo que se anularía, para avisar (por ejemplo, el *kill switch* de una VPN).
        overrides: String,
    },
    /// Cambiar la regla del Firewall de Windows.
    ChangeFirewallRule { rule_name: String },
    /// Revisar la configuración del programa dueño: ReWALL no puede ganarle.
    AskOwner { owner_name: String },
    /// Cambiar o quitar la regla de ReWALL.
    EditRewallRule {
        filter_key: Key,
        filter_name: String,
    },
    /// Volver a probar la conexión.
    Retry,
}

impl Action {
    /// Fase en la que ReWALL podrá hacerlo él mismo; `None` si lo hace el usuario.
    pub fn phase(&self) -> Option<u8> {
        match self {
            Self::DeleteProviderObjects { .. }
            | Self::DeleteFilter { .. }
            | Self::HardPermit { .. }
            | Self::ChangeFirewallRule { .. } => Some(4),
            Self::EditRewallRule { .. } => Some(3),
            Self::AskOwner { .. } | Self::Retry => None,
        }
    }
}
