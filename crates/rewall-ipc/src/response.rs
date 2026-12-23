//! Lo que el servicio contesta y los avisos que manda.

use rewall_diag::{Diagnosis, Program, StatusReport};
use rewall_model::UtcTime;
use serde::{Deserialize, Serialize};

use crate::json;
use crate::limits::MAX_RESPONSE_BYTES;
use crate::refusal::Refusal;
use crate::request::PageLimit;

/// La respuesta a una petición.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Status(Box<StatusReport>),
    History(HistoryPage),
    /// El servicio no mira el programa ([`ProgramPath`](crate::ProgramPath)): su identidad va vacía y
    /// la pone el cliente.
    Explanation(Box<Diagnosis>),
    /// Lo siguiente que llega por la conexión son avisos.
    Subscribed,
    /// El cambio está hecho.
    Done,
    Refused(Refusal),
}

/// Lo que el servicio manda a quien se ha suscrito, solo de sus programas y del sistema (D19).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Notice {
    /// Un programa bloqueado.
    Block(Box<BlockEntry>),
    /// El bloqueo de un aviso anterior, con más veces: se pone al día sin volver a enseñarlo.
    Update(Box<BlockEntry>),
    /// Varios a la vez, en un solo aviso.
    Many {
        blocks: Vec<BlockBrief>,
        /// Cuántos más hay, sin nombrarlos.
        more: u64,
    },
}

/// El número de un bloqueo del historial. Lo pone el servicio, cada vez más alto, y no cambia aunque
/// el bloqueo se repita: así no salta de página mientras se lee la lista.
///
/// Saberlo no da derecho a verlo: el servicio comprueba de quién es (D19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BlockId(pub u64);

/// Un bloqueo del historial: el mismo programa, por la misma causa, las veces que haya ocurrido.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockEntry {
    pub id: BlockId,
    pub diagnosis: Diagnosis,
    /// Cuántas veces.
    pub count: u64,
    pub first_seen: UtcTime,
    pub last_seen: UtcTime,
    /// El usuario que pregunta ha silenciado el programa.
    pub muted: bool,
}

/// Un bloqueo, en corto, para nombrarlo junto a otros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockBrief {
    pub id: BlockId,
    pub program: Program,
}

/// Una página del historial.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryPage {
    /// Del `id` más alto al más bajo. Pueden ser menos de las pedidas aunque queden más.
    pub entries: Vec<BlockEntry>,
    /// Por dónde sigue. `None` si no hay más.
    pub next: Option<BlockId>,
    /// Entradas de este tramo que no caben en un mensaje ni ellas solas: se dice, no se callan.
    pub skipped: u32,
}

impl HistoryPage {
    /// Llena una página con las primeras de `entries`, hasta `limit` o hasta lo que cabe en un
    /// mensaje.
    ///
    /// Una entrada la puede engordar cualquiera, con un programa de ruta larguísima. Por eso, si no
    /// caben todas, siguen en la página siguiente ([`Self::next`]), y la que no cabe ni sola se salta
    /// y se cuenta ([`Self::skipped`]): una no puede esconder a las demás.
    pub fn fill(limit: PageLimit, entries: impl IntoIterator<Item = BlockEntry>) -> Self {
        let mut page = Self::default();
        let mut bytes = 0;
        for entry in entries {
            if page.entries.len() == usize::from(limit.get()) {
                page.next = Some(entry.id);
                break;
            }
            let Some(size) = page_size_with_only(&entry) else {
                page.skipped = page.skipped.saturating_add(1);
                continue;
            };
            if bytes + size > MAX_RESPONSE_BYTES {
                page.next = Some(entry.id);
                break;
            }
            bytes += size;
            page.entries.push(entry);
        }
        page
    }
}

/// Lo que ocupa una respuesta con solo esa entrada, o `None` si no se puede mandar. La suma de las
/// de varias nunca se queda corta: cuenta de más lo que rodea a cada una.
fn page_size_with_only(entry: &BlockEntry) -> Option<usize> {
    /// Como [`Response::History`], sin copiar la entrada y con los números más largos.
    #[derive(Serialize)]
    struct Only<'a> {
        history: Page<'a>,
    }
    #[derive(Serialize)]
    struct Page<'a> {
        entries: [&'a BlockEntry; 1],
        next: BlockId,
        skipped: u32,
    }
    let only = Only {
        history: Page {
            entries: [entry],
            next: BlockId(u64::MAX),
            skipped: u32::MAX,
        },
    };
    json::encode(&only, MAX_RESPONSE_BYTES)
        .ok()
        .map(|body| body.len())
}
