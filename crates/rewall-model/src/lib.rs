//! Modelo de datos de ReWALL: tipos puros de WFP, sin Windows ni `unsafe`.
//!
//! - [`Guid`] y [`Key`] (GUID o nombre desconocido), con la tabla de nombres de `fwpmu.h`
//!   ([`wellknown`], [`known_name`], [`known_guid`]).
//! - Capas que importan a ReWALL ([`layer`]).
//! - Proveedores, subcapas, capas y filtros ([`Provider`], [`SubLayer`], [`LayerInfo`],
//!   [`Filter`]), con sus condiciones ([`Condition`]), acciones ([`FilterAction`]) y flags
//!   ([`flags`]).
//! - Fuerza de una acción en el arbitraje ([`ActionStrength`]).
//! - Eventos de red ([`NetEvent`]), el estado de su recogida ([`EventCollectionStatus`]) y la
//!   foto del estado de WFP ([`WfpSnapshot`]).
//! - Lo que el diagnóstico pregunta al sistema ([`SystemProbe`]), incluida la identidad de un
//!   programa ([`ProgramIdentity`]: versión y firma). Lo que no se pudo comprobar son datos
//!   ([`ProbeError`]), que se redactan al enseñarlos.
//! - Por qué no se usa la carpeta de datos de ReWALL ([`FolderProblem`]).
//! - El idioma de los textos ([`Lang`], [`tr!`]).
//! - La identidad fija de ReWALL en WFP: proveedor, subcapa y su peso ([`identity`]).
//! - Un contador de trabajo para los tests que vigilan el coste ([`work`]).
//!
//! Todo lo que llega de fuera se guarda aunque no se conozca (variantes `Unknown`): leer un
//! estado de WFP nunca falla por un valor nuevo.

#![forbid(unsafe_code)]

pub mod action;
pub mod condition;
pub mod event;
pub mod flags;
mod folder_problem;
mod guid;
pub mod identity;
mod key;
mod lang;
pub mod layer;
mod object;
pub mod probe;
mod probe_error;
mod snapshot;
pub mod wellknown;
mod wfp_reason;
pub mod work;

pub use action::{ActionStrength, ActionType, FilterAction};
pub use condition::{Condition, ConditionValue, MatchType, utf16le_to_string};
pub use event::{Direction, EventCollectionStatus, NetEvent, NetEventKind, UtcTime};
pub use flags::Flags;
pub use folder_problem::FolderProblem;
pub use guid::{Guid, GuidParseError};
pub use key::{Key, known_guid, known_name};
pub use lang::Lang;
pub use layer::{IpVersion, KnownLayer};
pub use object::{Filter, LayerInfo, Provider, RequestedWeight, SubLayer};
pub use probe::{
    FileStamp, KnownFolder, ProgramIdentity, ServiceState, Signature, SignatureSource, StartType,
    SystemProbe, UninstallEntry, VersionInfo,
};
pub use probe_error::{
    ProbeError, ProbeReason, ProbeSubject, RegistryView, SignatureReason, UnreadableDrive,
    WindowsCode, WindowsError,
};
pub use snapshot::{MAX_DESCRIPTION_CHARS, MAX_NAME_CHARS, SnapshotParts, WfpSnapshot, cut_text};
pub use wfp_reason::WfpReason;
