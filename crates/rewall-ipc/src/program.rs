//! La ruta de un programa que manda un cliente.

use std::fmt;

use rewall_model::Lang;
use serde::{Deserialize, Serialize};

use crate::limits::MAX_PROGRAM_PATH_UNITS;

/// La ruta NT de un programa (`\device\harddiskvolume2\…`), como la da WFP y como la escribe un
/// cliente.
///
/// # Es solo texto: el servicio nunca la abre
///
/// El servicio es LocalSystem y cualquier usuario de la sesión puede mandarle una consulta. Si
/// abriera la ruta, o mirara si existe, haría por encargo lo que ese usuario no puede: leer archivos
/// de otros, saber si están ahí o entregar por NTLM las credenciales del equipo a un servidor de red
/// (W3 de `THREAT-MODEL.md`). Por eso el servicio solo la **compara**
/// ([`rewall_diag::app_id_key`]) con las de los filtros, los bloqueos y los programas silenciados, y
/// lo que explica con ella no lleva ni versión ni firma: la identidad del programa la comprueba el
/// propio cliente, con los permisos de su usuario.
///
/// Este tipo no lo impide por sí mismo: quien lo use no debe dársela a nada que toque el disco,
/// **tampoco a un [`SystemProbe`](rewall_model::SystemProbe) que lo haga**, como `LiveProbe`. No
/// tiene `AsRef<Path>` a propósito.
///
/// Al leerla solo se comprueba que no esté vacía, que quepa en una ruta de Windows y que no lleve
/// caracteres de control, que ningún nombre de archivo de Windows puede tener.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ProgramPath(String);

impl ProgramPath {
    pub fn new(text: impl Into<String>) -> Result<Self, BadProgramPath> {
        let text = text.into();
        if text.is_empty() {
            Err(BadProgramPath::Empty)
        } else if text.contains(|c: char| c < ' ') {
            Err(BadProgramPath::Control)
        } else if text.encode_utf16().count() > MAX_PROGRAM_PATH_UNITS {
            Err(BadProgramPath::TooLong)
        } else {
            Ok(Self(text))
        }
    }

    /// El texto, para compararlo o enseñarlo.
    pub fn as_text(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ProgramPath {
    type Error = BadProgramPath;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(text)
    }
}

/// Por qué un texto no puede ser la ruta de un programa.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadProgramPath {
    Empty,
    /// Más de [`MAX_PROGRAM_PATH_UNITS`].
    TooLong,
    /// Lleva un carácter de control.
    Control,
}

impl BadProgramPath {
    /// Detrás de dos puntos: sin mayúscula ni punto final.
    pub fn text(self, lang: Lang) -> &'static str {
        match self {
            Self::Empty => lang.pick("la ruta está vacía", "the path is empty"),
            Self::TooLong => lang.pick("la ruta es demasiado larga", "the path is too long"),
            Self::Control => lang.pick(
                "la ruta lleva un carácter de control",
                "the path contains a control character",
            ),
        }
    }
}

/// En español, para los tests y el desarrollo; al usuario se le enseña [`BadProgramPath::text`].
impl fmt::Display for BadProgramPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text(Lang::Es))
    }
}

impl std::error::Error for BadProgramPath {}
