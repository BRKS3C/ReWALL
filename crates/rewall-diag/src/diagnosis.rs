//! `Diagnosis`: lo que ReWALL sabe de un descarte, listo para pintarlo como texto o JSON
//! (`PLANS.md`, "Especificación del diagnóstico" → "Salida").
//!
//! **Son datos, sin frases en ningún idioma** (R42): las notas ([`Note`]), los motivos
//! ([`ProbeReason`], [`ProbeError`]) y los nombres que pone ReWALL ([`OwnerName`]) se redactan al
//! pintarlos, en el idioma de quien los lee. Los únicos textos son los de fuera: nombres,
//! descripciones, rutas y mensajes de Windows.

use std::net::IpAddr;

use rewall_model::{
    Condition, Direction, Key, ProbeError, ProbeReason, ProgramIdentity, ServiceState, UtcTime,
};
use serde::{Deserialize, Serialize};

use crate::known::KnownName;
use crate::query::Query;

/// El diagnóstico de un descarte o de una consulta sin evento.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnosis {
    /// El programa que se quedó sin red.
    pub program: Program,
    pub verdict: Verdict,
    /// La conexión descartada, tal como la da el evento.
    pub connection: Option<Connection>,
    /// La consulta, en un diagnóstico sin evento ([`crate::explain_program`]).
    pub query: Option<Query>,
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
    /// Paso 9: permisos de más peso para otros programas en la subcapa que bloquea.
    pub others: Option<OthersAllowed>,
    /// El simulador, capa por capa, en un diagnóstico sin evento.
    pub simulation: Vec<LayerSimulation>,
    /// Caso de la tabla del plan (`A`–`H`). `None` si no se puede decidir (por ejemplo, el
    /// evento no es un descarte).
    pub case: Option<Case>,
    /// Paso 10: lo que se puede hacer, de más a menos recomendable.
    pub actions: Vec<Action>,
    /// Observaciones para el usuario.
    pub notes: Vec<Note>,
}

/// Una observación para el usuario, con sus valores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Note {
    /// El evento no es un descarte: no hay nada que explicar.
    NotADrop { event_type: u32 },
    /// La capa del evento no está en la foto de WFP.
    LayerMissing { layer_id: u16 },
    /// La capa solo ve lo que ya se descartó.
    DiscardLayer { layer: String },
    /// El filtro del evento ya no está en la foto.
    FilterGone { filter_id: u64 },
    /// El filtro está en otra capa que la del evento.
    OtherLayer {
        filter_id: u64,
        filter_layer: String,
        event_layer: String,
    },
    /// La consulta no dice qué programa es.
    ProgramNotGiven,
    /// Hay filtros del mismo peso que el que decide, y no se sabe cuál consulta antes Windows.
    SameWeightFilters,
    /// La subcapa del filtro no está en la foto.
    SubLayerMissing { key: Key },
    /// El proveedor del filtro no está en la foto.
    ProviderMissing { key: Key },
    /// La acción del filtro (`FWP_ACTION_PERMIT`…) no es un bloqueo.
    NotABlock { action: String },
    /// La app de la Store no declara que necesite la red.
    Capability,
    /// Lo decide un driver.
    Callout,
    /// Un permiso duro anularía el bloqueo, que puede ser el *kill switch* de una VPN.
    HardPermitOverrides { owner: OwnerName },
    /// La subcapa que bloquea pesa lo mismo que la de ReWALL.
    TieWithRewall { weight: u16 },
    /// No se sabe si el dueño sigue instalado.
    OwnerUnknown { owner: OwnerName },
    /// El filtro sigue ahí aunque se desinstale el programa que lo creó.
    PersistentOrphan,
    /// Sin la subcapa del filtro no se sabe si una regla de ReWALL podría ganarle.
    CannotCompare,
    /// Hay una regla que permite el programa y Windows no la aplica: su ruta solo se diferencia
    /// de la del programa en las mayúsculas, y Windows las compara letra a letra (D14).
    PermitLetterCase {
        filter_id: u64,
        filter_name: String,
        /// De quién es la regla, que puede no ser quien bloquea.
        owner: OwnerName,
        /// La primera letra de la regla que lo impide; Windows la escribe en minúscula.
        letter: char,
        /// Cuántas reglas más hay en el mismo caso.
        more: usize,
    },
}

/// El programa (R03): qué es, dónde está, quién lo hizo y quién lo firma.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    /// Ruta NT que da WFP (`\device\harddiskvolume2\…`), en minúsculas.
    pub nt_path: Option<String>,
    /// Ruta normal (`C:\…`), si el sistema sabe traducirla, con sus mayúsculas reales si el
    /// archivo existe.
    pub path: Option<String>,
    /// Nombre del ejecutable (`java.exe`).
    pub exe_name: Option<String>,
    /// Nombre legible: la descripción del archivo, si no su producto y si no el nombre del
    /// ejecutable (`Java(TM) Platform SE binary`).
    #[serde(default)]
    pub name: Option<String>,
    /// Lo que dicen su recurso de versión y su firma. `None` si no hay ruta normal que mirar.
    #[serde(default)]
    pub identity: Option<IdentityStatus>,
    /// SID del paquete, en las apps de la Store.
    pub package_sid: Option<String>,
}

/// Qué se sabe de la identidad de un programa.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum IdentityStatus {
    /// Su recurso de versión y su firma.
    Known(ProgramIdentity),
    /// El archivo ya no existe en esa ruta.
    Missing,
    /// No se sabe (una ruta de red, que ReWALL no consulta; acceso denegado…).
    Unknown { reason: ProbeReason },
}

/// Qué le pasa al programa (o a una capa, en el simulador).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// El tráfico pasa.
    Permitted,
    /// El tráfico se descarta.
    Blocked,
    /// Depende de algo que no se puede saber sin probar: lo decide un driver (callout) o dos
    /// filtros del mismo peso que harían cosas distintas.
    Depends,
    /// No se puede decir (el evento no es un descarte).
    Unknown,
}

/// Un filtro, en corto, para citarlo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRef {
    pub filter_id: u64,
    pub name: String,
    /// Acción (`FWP_ACTION_PERMIT`…).
    pub action: String,
    /// Rango del peso efectivo (sus 4 bits altos).
    pub weight_range: u8,
    /// Nombre de su subcapa o, si no está en la foto, su clave.
    pub sublayer: String,
    /// Peso de su subcapa, si está en la foto.
    pub sublayer_weight: Option<u16>,
}

/// Lo que el simulador deduce de una capa para una consulta (`PLANS.md`, "Simulador de
/// arbitraje").
///
/// El veredicto es el del **caso general**: el de una conexión a la que no se refiere ningún
/// filtro dudoso (uno cuyas condiciones dependen de algo que la consulta no sabe, como el
/// destino). Los filtros dudosos que lo cambiarían van en `exceptions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerSimulation {
    pub layer: Key,
    /// Nombre corto (`ALE_AUTH_CONNECT_V4`).
    pub layer_name: String,
    /// `Permitted`, `Blocked` o `Depends`.
    pub verdict: Verdict,
    /// El filtro cuya acción se queda (`None` si ningún filtro coincide: la capa permite). Si
    /// el veredicto es `Depends`, el que lo deja sin decidir (un callout o un empate).
    pub decided_by: Option<FilterRef>,
    /// Las subcapas con filtros activos en la capa, de más a menos peso.
    pub sublayers: Vec<SubLayerResult>,
    /// Filtros de la subcapa que decide, con menos peso que `decided_by`, que también
    /// coincidían y habrían hecho lo contrario (por ejemplo, el bloqueo general que un permiso
    /// le gana). Los primeros; el total, en `overridden_count`.
    pub overridden: Vec<FilterRef>,
    pub overridden_count: usize,
    /// Filtros dudosos que, si se aplicaran, cambiarían el veredicto, agrupados por motivo.
    pub exceptions: Vec<ExceptionGroup>,
}

/// Lo que decide una subcapa en el caso general.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubLayerResult {
    pub key: Key,
    pub name: String,
    /// `None` si la subcapa no está en la foto.
    pub weight: Option<u16>,
    pub decision: SubLayerDecision,
    /// El filtro que decide (en `Depends`, el primero de los empatados).
    pub filter: Option<FilterRef>,
    /// Filtros dudosos que van antes del que decide o empatan con él: si alguno se aplicara,
    /// la subcapa podría decidir otra cosa.
    pub doubtful_before: usize,
}

/// La acción con la que sale una subcapa, con su derecho (duro o blando).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubLayerDecision {
    /// Ningún filtro coincide: la subcapa no decide nada.
    NoMatch,
    Permit {
        hard: bool,
    },
    Block {
        hard: bool,
    },
    /// Un callout: lo decide su driver.
    Driver,
    /// Filtros del mismo peso que harían cosas distintas: Windows no documenta cuál va antes.
    Depends,
}

/// Filtros dudosos que cambiarían el veredicto de una capa, por el mismo motivo y con el
/// mismo resultado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionGroup {
    pub reason: ExceptionReason,
    /// Lo que daría la capa si se aplicara uno de ellos.
    pub verdict: Verdict,
    pub count: usize,
    /// Los primeros, en el orden en que Windows los consulta.
    pub examples: Vec<FilterRef>,
}

/// Por qué un filtro es dudoso.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExceptionReason {
    /// Sus condiciones miran datos que la consulta no sabe (nombres cortos de los campos:
    /// `IP_REMOTE_ADDRESS`, `ALE_USER_ID`…).
    Unknown { fields: Vec<String> },
    /// Es un callout con el mismo peso que el filtro que decide: si Windows lo consulta
    /// antes, decide su driver.
    SameWeight,
    /// Es un callout que puede decidir o dejar pasar al siguiente filtro
    /// (`FWP_ACTION_CALLOUT_UNKNOWN`).
    Driver,
}

/// "Por qué otros programas sí" (paso 9): permisos de la misma subcapa y capa que el bloqueo,
/// con más peso, para otros programas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OthersAllowed {
    /// Cuántos filtros de permiso.
    pub permits: usize,
    /// A cuántos programas distintos (rutas) dan paso.
    pub programs: usize,
    /// Algunos de esos programas (nombre del ejecutable, sin repetir y por orden alfabético).
    pub examples: Vec<String>,
    /// Permisos con más peso para este mismo programa que no coinciden con la conexión (por
    /// ejemplo, solo para otro puerto, o con otras mayúsculas en la ruta:
    /// [`Note::PermitLetterCase`]).
    pub own: usize,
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

/// El dueño del filtro y si sigue instalado (pasos 6 y 7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerStatus {
    /// Nombre para mostrar.
    pub name: OwnerName,
    pub category: OwnerCategory,
    /// Qué clase de programa es, si es de otro fabricante ([`OwnerCategory::ThirdParty`]).
    pub kind: Option<ProductKind>,
    /// Cómo se supo la categoría.
    pub identified_by: CategorySource,
    pub state: InstallState,
    /// Las pruebas, de más a menos fiables.
    pub evidence: Vec<Evidence>,
}

/// Cómo se llama un dueño.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerName {
    /// Está en la tabla de proveedores conocidos: el nombre lo pone ReWALL, en cada idioma.
    Known(KnownName),
    /// El de su proveedor o su subcapa, tal como llega de WFP (o su clave, si no está en la foto).
    Given(String),
}

/// Categoría del dueño.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerCategory {
    Rewall,
    /// Los tests de ReWALL (sus GUID de `CLAUDE.md`): objetos de una prueba en curso.
    RewallTests,
    WindowsFirewall,
    /// Otro componente de Windows.
    Windows,
    /// Otro programa: cortafuegos, VPN, antivirus o desconocido ([`ProductKind`]).
    ThirdParty,
}

/// Qué clase de programa es un dueño de otro fabricante.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductKind {
    Firewall,
    Vpn,
    Antivirus,
    /// No se sabe qué es.
    Unknown,
}

/// Cómo se supo la categoría del dueño.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum CategorySource {
    /// Su proveedor (o, si el filtro no tiene, su subcapa) está en la tabla de proveedores
    /// conocidos ([`crate::known_objects`]).
    Table { key: Key },
    /// Es un objeto de Windows de `fwpmu.h` o de un proveedor del servicio `mpssvc`.
    BuiltIn,
    /// Un proveedor de Windows cuyo GUID cambia en cada arranque: lo dicen su nombre y su
    /// descripción exactos, que no declare servicio ni tenga subcapas propias y que todos sus
    /// filtros estén en `sublayer`, su subcapa de Windows ([`crate::known_volatile_providers`]).
    Description { sublayer: Key },
    /// Una palabra de su nombre o de su descripción ("firewall", "VPN"…).
    Keyword { word: String },
    /// Nada lo dice.
    Unknown,
}

/// Por qué una entrada de "Programas instalados" se parece al dueño.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallMatch {
    /// Su nombre contiene el del proveedor.
    Name,
    /// Su editor contiene el nombre del proveedor.
    Publisher,
    /// Su nombre es uno de los de la tabla de proveedores conocidos.
    Known,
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
    /// Son objetos de los tests de ReWALL: solo existen mientras dura una prueba (sesiones
    /// dinámicas, `tests/README.md`).
    TestObjects,
    /// Es un componente de Windows.
    BuiltIn,
    /// El proveedor no dijo qué servicio lo registró.
    NoServiceDeclared,
    /// Estado del servicio del proveedor.
    Service { name: String, state: ServiceState },
    /// No se pudo comprobar el servicio.
    ServiceUnchecked { name: String, error: ProbeError },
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
        error: Option<ProbeError>,
    },
    /// Sus filtros nombran más programas que parecen suyos de los que se comprueban
    /// (`checked`, el tope): los demás se quedan sin mirar, como un programa sin comprobar.
    MoreProgramsUnchecked { checked: usize },
    /// Una entrada de "Programas instalados" que se parece al dueño.
    UninstallEntry {
        display_name: String,
        publisher: Option<String>,
        version: Option<String>,
        matched_by: UninstallMatch,
    },
    /// Ninguna entrada de "Programas instalados" se parece al dueño.
    NoUninstallEntry,
    /// No se pudo leer la lista de programas instalados.
    UninstallUnchecked { error: ProbeError },
    /// Un servicio que la tabla de proveedores conocidos asocia al producto. `state` es `None`
    /// si no se pudo comprobar.
    KnownService {
        name: String,
        state: Option<ServiceState>,
        error: Option<ProbeError>,
    },
    /// Donde la tabla de proveedores conocidos dice que se instala su programa.
    KnownProgram {
        /// Ruta del programa, o con la carpeta del sistema sin resolver
        /// (`%ProgramFiles%\amwall\amwall.exe`) si no se pudo saber dónde está.
        path: String,
        /// `None` si no se pudo comprobar.
        exists: Option<bool>,
        /// Su carpeta (`C:\Program Files\amwall`).
        folder: Option<String>,
        folder_exists: Option<bool>,
        /// Por qué no se pudo comprobar, si falló.
        error: Option<ProbeError>,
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
        overrides: OwnerName,
    },
    /// Cambiar la regla del Firewall de Windows.
    ChangeFirewallRule { rule_name: String },
    /// Revisar la configuración del programa dueño: ReWALL no puede ganarle.
    AskOwner { owner_name: OwnerName },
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
