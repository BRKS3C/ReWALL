//! Por qué ReWALL no usa su carpeta de datos, **como datos**, igual que [`crate::ProbeReason`]: lo da
//! `rewall-sys` y se redacta al enseñarlo, en el idioma de quien lo lee (R42).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Lang, ProbeReason};

/// La carpeta no es una en la que solo entren SYSTEM y los administradores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FolderProblem {
    /// Ya existía y es de otra cuenta. En `%ProgramData%` la puede crear cualquiera.
    ForeignOwner,
    /// Sus permisos no son los que le puso ReWALL.
    OtherPermissions,
    /// Con su nombre hay un enlace o un archivo.
    NotAFolder,
    /// No se puede crear ni abrir.
    Unavailable { reason: ProbeReason },
}

impl FolderProblem {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        let text = match self {
            Self::ForeignOwner => lang.pick(
                "ya existía y es de otra cuenta",
                "it already existed and belongs to another account",
            ),
            Self::OtherPermissions => lang.pick(
                "sus permisos no son los que le puso ReWALL",
                "its permissions are not the ones ReWALL gave it",
            ),
            Self::NotAFolder => lang.pick(
                "es un enlace o un archivo, no una carpeta",
                "it is a link or a file, not a folder",
            ),
            Self::Unavailable { reason } => return reason.text(lang),
        };
        text.to_owned()
    }
}

/// En español, para los tests y el desarrollo; al usuario se le enseña [`FolderProblem::text`].
impl fmt::Display for FolderProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

impl std::error::Error for FolderProblem {}

impl From<ProbeReason> for FolderProblem {
    fn from(reason: ProbeReason) -> Self {
        Self::Unavailable { reason }
    }
}
