//! Una línea del historial, y de quién es y qué causa tiene un bloqueo.
//!
//! Un bloqueo se escribe entero ([`Line::Block`]) y, cada vez que se repite, solo sus veces ([`Line::Again`]),
//! siempre en el mismo archivo y detrás. Un campo nuevo en lo que se guarda (también en [`Diagnosis`]) lleva
//! `#[serde(default)]`: si no, al actualizar ReWALL no se podría leer lo de antes.

use std::borrow::Cow;

use rewall_diag::{Case, Diagnosis};
use rewall_model::{Direction, Key, UtcTime};
use serde::{Deserialize, Serialize};

/// Lo más que ocupa una línea. Una normal ocupa de 1 a 5 KiB; con la ruta más larga de Windows, no llega.
pub(super) const MAX_LINE: usize = 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Line<'a> {
    Block(Box<BlockLine<'a>>),
    Again { id: u64, times: Times },
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct BlockLine<'a> {
    pub(super) id: u64,
    /// El SID del usuario del programa, como lo da WFP.
    pub(super) user: Option<Cow<'a, str>>,
    pub(super) times: Times,
    pub(super) diagnosis: Cow<'a, Diagnosis>,
}

/// Cuántas veces, y cuándo la primera y la última.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Times {
    pub(super) count: u64,
    pub(super) first: UtcTime,
    pub(super) last: UtcTime,
}

impl Times {
    /// Con las de `more`, que acaban de pasar. Una última vez que está en el futuro es de cuando el reloj
    /// estaba mal: vale la de ahora.
    pub(super) fn plus(self, more: Self, now: UtcTime) -> Self {
        Self {
            count: self.count.saturating_add(more.count),
            first: self.first.min(more.first),
            last: if self.last > now {
                more.last
            } else {
                self.last.max(more.last)
            },
        }
    }
}

impl Line<'_> {
    /// Con su final de línea: JSON escapa los que haya en los textos. `None` si pasa de [`MAX_LINE`].
    pub(super) fn encode(&self) -> Option<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self).ok()?;
        bytes.push(b'\n');
        (bytes.len() <= MAX_LINE).then_some(bytes)
    }

    pub(super) fn decode(bytes: &[u8]) -> Option<Line<'static>> {
        serde_json::from_slice(bytes).ok()
    }
}

/// De quién es un bloqueo (D19).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Owner {
    /// De Windows: lo ven todos.
    System,
    /// Del usuario con ese SID.
    User(String),
    /// No se sabe: solo lo ve el administrador.
    Unknown,
}

impl Owner {
    /// `user` es el SID que da WFP y `app`, el programa.
    pub fn of(user: Option<&str>, app: Option<&str>) -> Self {
        /// SYSTEM, LOCAL SERVICE y NETWORK SERVICE.
        const ACCOUNTS: [&str; 3] = ["S-1-5-18", "S-1-5-19", "S-1-5-20"];
        /// Las cuentas virtuales de los servicios (`NT SERVICE\…`).
        const SERVICES: &str = "S-1-5-80-";
        /// El núcleo. Los demás programas son una ruta (`\device\…`): ninguno puede llamarse así.
        const KERNEL: &str = "System";
        match user.filter(|sid| !sid.is_empty()) {
            Some(sid) if ACCOUNTS.contains(&sid) || sid.starts_with(SERVICES) => Self::System,
            Some(sid) => Self::User(sid.to_owned()),
            None if app.is_some_and(|app| app.eq_ignore_ascii_case(KERNEL)) => Self::System,
            None => Self::Unknown,
        }
    }
}

/// Lo que tienen en común los descartes de una entrada: el usuario, el programa (su ruta y su identidad) y la causa. El filtro cuenta
/// por su nombre: muchos cortafuegos crean los suyos de nuevo cada vez que arrancan, con otra clave. El destino
/// no cuenta: un programa sin red prueba con muchos.
#[derive(Hash)]
pub(super) struct Cause<'a> {
    owner: &'a Owner,
    app: Option<String>,
    /// Quién es el archivo de esa ruta, tal como se enseña: en ella puede haber otro, y lo que se bloqueó a
    /// uno no se le apunta a otro.
    identity: Option<String>,
    package: Option<&'a str>,
    case: Option<Case>,
    provider: Option<&'a Key>,
    filter: Option<FilterName<'a>>,
    direction: Option<Direction>,
}

#[derive(Hash)]
enum FilterName<'a> {
    Name(&'a str),
    /// Sin nombre, su clave.
    Key(&'a Key),
}

impl<'a> Cause<'a> {
    pub(super) fn of(owner: &'a Owner, diagnosis: &'a Diagnosis) -> Self {
        let program = &diagnosis.program;
        let filter = diagnosis.filter.as_ref();
        Self {
            owner,
            // Solo las ASCII, como al agruparlos.
            app: program.nt_path.as_deref().map(str::to_ascii_lowercase),
            identity: program
                .identity
                .as_ref()
                .and_then(|identity| serde_json::to_string(identity).ok()),
            package: program.package_sid.as_deref(),
            case: diagnosis.case,
            provider: diagnosis.provider.as_ref().map(|provider| &provider.key),
            filter: filter.map(|filter| match filter.name.as_str() {
                "" => FilterName::Key(&filter.key),
                name => FilterName::Name(name),
            }),
            direction: diagnosis.connection.as_ref().and_then(|c| c.direction),
        }
    }
}
