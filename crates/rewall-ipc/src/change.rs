//! Los cambios: lo que solo puede pedir la interfaz de ReWALL (R30).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::program::ProgramPath;

/// Un cambio, para el usuario que lo pide.
///
/// En esta fase, solo si un programa avisa: no cambia lo que pasa o se bloquea. Lo silenciado sigue
/// saliendo en el historial.
///
/// No se puede leer con `serde`: a quien atiende le llega como [`UnverifiedChange`].
///
/// ```compile_fail,E0277
/// let _: rewall_ipc::ChangeRequest = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeRequest {
    /// No avisar más de los bloqueos de este programa.
    Mute { program: ProgramPath },
    /// Volver a avisar.
    Unmute { program: ProgramPath },
}

/// Cómo se lee un [`ChangeRequest`]: con los mismos campos, o no compila.
#[derive(Deserialize)]
#[serde(
    remote = "ChangeRequest",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum ChangeRequestDef {
    Mute { program: ProgramPath },
    Unmute { program: ProgramPath },
}

/// La prueba de que el cliente es la interfaz de ReWALL: su ejecutable instalado y en la sesión
/// activa.
///
/// La implementa **solo** el tipo que da la verificación del proceso cliente en `rewall-sys`, que no
/// se puede conseguir de otra forma. Una implementación nueva es una forma nueva de saltarse R30:
/// `grep "VerifiedClient for"` las enseña todas.
pub trait VerifiedClient {}

/// Un cambio que ha llegado por el pipe y que aún no se puede atender: para saber qué pide hay que
/// demostrar que el cliente **de esa misma conexión** está verificado.
///
/// ```compile_fail,E0616
/// fn peek(change: rewall_ipc::UnverifiedChange) -> rewall_ipc::ChangeRequest {
///     change.0
/// }
/// ```
///
/// ```compile_fail,E0277
/// struct AnyClient;
/// fn serve(change: rewall_ipc::UnverifiedChange) -> rewall_ipc::ChangeRequest {
///     change.authorize(&AnyClient)
/// }
/// ```
#[derive(Deserialize)]
#[serde(transparent)]
pub struct UnverifiedChange(#[serde(with = "ChangeRequestDef")] ChangeRequest);

impl UnverifiedChange {
    pub fn authorize(self, _client: &impl VerifiedClient) -> ChangeRequest {
        self.0
    }
}

/// Sin decir qué pide: tampoco se puede ver así.
impl fmt::Debug for UnverifiedChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnverifiedChange")
    }
}
