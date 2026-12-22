//! Por qué el servicio no atiende una petición.

use rewall_model::{Lang, WfpReason, tr};
use serde::{Deserialize, Serialize};

/// Un motivo, como dato: lo redacta el cliente en el idioma de su usuario ([`Self::text`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Refusal {
    /// Es un cambio y quien lo pide no es la interfaz de ReWALL.
    NotAllowed,
    /// Ese bloqueo no está en el historial, o es de otro usuario: no se dice cuál de las dos.
    NoSuchBlock,
    /// Demasiadas peticiones seguidas o demasiados clientes.
    Busy,
    /// No cabe otro programa silenciado.
    TooManyMuted,
    /// La respuesta no cabe en un mensaje.
    TooLarge,
    /// No se pudo leer WFP.
    Wfp { reason: WfpReason },
    /// Falló otra cosa; el motivo queda en el registro del servicio, que puede nombrar lo de otro
    /// usuario.
    Failed,
}

impl Refusal {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match self {
            Self::NotAllowed => fixed(
                "solo la interfaz de ReWALL puede pedir ese cambio",
                "only the ReWALL interface can request that change",
            ),
            Self::NoSuchBlock => fixed(
                "ese bloqueo ya no está en el historial",
                "that block is no longer in the history",
            ),
            Self::Busy => fixed(
                "el servicio está ocupado: vuelve a probar en unos segundos",
                "the service is busy: try again in a few seconds",
            ),
            Self::TooManyMuted => fixed(
                "no caben más programas silenciados",
                "there is no room for more muted programs",
            ),
            Self::TooLarge => fixed(
                "la respuesta es demasiado grande para enviarla",
                "the answer is too large to send",
            ),
            Self::Wfp { reason } => {
                let reason = reason.text(lang);
                tr!(
                    lang,
                    "el servicio no pudo leer WFP: {reason}",
                    "the service could not read WFP: {reason}"
                )
            }
            Self::Failed => fixed("el servicio no pudo hacerlo", "the service could not do it"),
        }
    }

    /// Uno de cada, para los tests.
    #[cfg(test)]
    pub(crate) fn examples() -> Vec<Self> {
        vec![
            Self::NotAllowed,
            Self::NoSuchBlock,
            Self::Busy,
            Self::TooManyMuted,
            Self::TooLarge,
            Self::Wfp {
                reason: WfpReason::AccessDenied,
            },
            Self::Failed,
        ]
    }
}
