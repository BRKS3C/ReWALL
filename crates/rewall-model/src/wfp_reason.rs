//! Por qué no se pudo leer WFP, **como datos**, igual que [`crate::ProbeReason`]: lo da `rewall-sys`
//! y se redacta al enseñarlo, en el idioma de quien lo lee (R42).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Lang, tr};

/// Por qué falló una consulta a WFP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WfpReason {
    /// Hace falta ser administrador.
    AccessDenied,
    /// La recogida de eventos de WFP está apagada.
    EventsDisabled,
    /// Una llamada a la API falló.
    Api {
        /// La función (`FwpmFilterEnum0`…).
        call: String,
        /// Lo que devolvió: un error de Win32 o un `HRESULT`.
        code: u32,
        /// Lo que dice Windows de ese código, que se deja como venga. Vacío si no dice nada.
        message: String,
    },
    /// El estado de WFP ocupa más de lo que se copia (`rewall_sys::wfp::MAX_SNAPSHOT_BYTES`).
    TooLarge { max_mib: u64 },
    /// WFP contestó, pero no con el valor de la opción que se le pidió.
    NoOptionValue,
}

impl WfpReason {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::AccessDenied => lang
                .pick(
                    "acceso denegado: hace falta ser administrador",
                    "access denied: administrator rights are needed",
                )
                .to_owned(),
            Self::EventsDisabled => lang
                .pick(
                    "la recogida de eventos de WFP está apagada",
                    "WFP event collection is off",
                )
                .to_owned(),
            Self::Api {
                call,
                code,
                message,
            } => {
                let returned = tr!(
                    lang,
                    "{call} devolvió 0x{code:08X}",
                    "{call} returned 0x{code:08X}"
                );
                if message.is_empty() {
                    returned
                } else {
                    format!("{returned} ({message})")
                }
            }
            Self::TooLarge { max_mib } => tr!(
                lang,
                "el estado de WFP pasa de {max_mib} MiB y no se lee entero (MAX_SNAPSHOT_BYTES)",
                "the WFP state is larger than {max_mib} MiB and is not read in full \
                 (MAX_SNAPSHOT_BYTES)"
            ),
            Self::NoOptionValue => lang
                .pick(
                    "WFP no dio el valor de la opción",
                    "WFP did not give the value of the option",
                )
                .to_owned(),
        }
    }
}

/// En español, para los tests y el desarrollo; al usuario se le enseña [`WfpReason::text`].
impl fmt::Display for WfpReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn el_texto_de_windows_se_deja_como_venga() {
        let api = |message: &str| WfpReason::Api {
            call: "FwpmFilterEnum0".into(),
            code: 0x8032_000D,
            message: message.into(),
        };
        let reason = api("No se encuentra.");
        assert_eq!(
            reason.text(Lang::Es),
            "FwpmFilterEnum0 devolvió 0x8032000D (No se encuentra.)"
        );
        assert_eq!(
            reason.text(Lang::En),
            "FwpmFilterEnum0 returned 0x8032000D (No se encuentra.)"
        );
        assert_eq!(
            api("").text(Lang::En),
            "FwpmFilterEnum0 returned 0x8032000D"
        );
        assert_eq!(reason.to_string(), reason.text(Lang::Es));
    }

    #[test]
    fn viaja_como_datos_y_vuelve() {
        for reason in [
            WfpReason::AccessDenied,
            WfpReason::EventsDisabled,
            WfpReason::Api {
                call: "FwpmFilterEnum0".into(),
                code: 5,
                message: "Acceso denegado.".into(),
            },
            WfpReason::TooLarge { max_mib: 256 },
            WfpReason::NoOptionValue,
        ] {
            let json = serde_json::to_string(&reason).unwrap();
            for lang in Lang::ALL {
                assert!(!json.contains(&reason.text(lang)), "{json}");
            }
            assert_eq!(serde_json::from_str::<WfpReason>(&json).unwrap(), reason);
        }
    }
}
