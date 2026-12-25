//! Qué enseña la ventana en cada caso: la lista de bloqueos del historial, ordenada y filtrada por lo que se
//! busca, y la explicación del elegido, la misma que da `rewall why --last`. Todo datos y texto, sin Slint ni
//! Windows.

use std::collections::HashSet;
use std::time::Duration;

use rewall_diag::{
    Diagnosis, Explanation, IdentityStatus, TextOptions, app_id_key, display_text, explanation,
};
use rewall_ipc::{BlockEntry, BlockId, HistoryPage};
use rewall_model::{Lang, Signature, UtcTime};

use crate::state::Down;
use crate::texts::{self, window as words};

/// Los bloqueos que la ventana llega a cargar: los más recientes.
pub const MAX_ENTRIES: usize = 2000;
/// Que un servicio que no acabara nunca de dar páginas no cuelgue la ventana.
const MAX_PAGES: usize = 64;

/// Lo que pasa como poco entre dos lecturas del historial: los avisos los puede provocar cualquiera y cada
/// lectura gasta lo que este usuario puede pedir al servicio.
pub const BETWEEN_READS: Duration = Duration::from_secs(2);

/// Lo que hay que esperar para volver a leer, si la última lectura fue hace `since`.
pub fn pause(since: Duration) -> Duration {
    BETWEEN_READS.saturating_sub(since)
}

/// El historial, juntado de sus páginas.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct History {
    pub entries: Vec<BlockEntry>,
    /// Los que no caben en ningún mensaje.
    pub skipped: u64,
    /// Había más de los que se cargan.
    pub truncated: bool,
}

/// Lee el historial entero, página a página. `page` pide la que empieza en ese número.
pub fn collect(
    mut page: impl FnMut(Option<BlockId>) -> Result<HistoryPage, Down>,
) -> Result<History, Down> {
    let mut history = History::default();
    let mut from = None;
    for _ in 0..MAX_PAGES {
        let got = page(from)?;
        history.skipped = history.skipped.saturating_add(u64::from(got.skipped));
        history.entries.extend(got.entries);
        // Cada página empieza más abajo que la anterior: si no, se acabó.
        match got.next {
            Some(next) if from.is_none_or(|from| next < from) => from = Some(next),
            _ => return Ok(bounded(history)),
        }
        if history.entries.len() >= MAX_ENTRIES {
            break;
        }
    }
    history.truncated = true;
    Ok(bounded(history))
}

fn bounded(mut history: History) -> History {
    if history.entries.len() > MAX_ENTRIES {
        history.entries.truncate(MAX_ENTRIES);
        history.truncated = true;
    }
    history
}

/// Una fila de la lista.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub id: BlockId,
    pub title: String,
    pub exe: String,
    pub when: String,
    pub count: String,
    pub muted: bool,
    /// La fila entera, para un lector de pantalla.
    pub accessible: String,
}

/// Lo que se ve del bloqueo elegido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detail {
    pub id: BlockId,
    /// Cuántas veces y cuándo.
    pub times: String,
    pub explanation: Explanation,
    /// El botón de silenciar, si se puede.
    pub mute: Option<String>,
    pub details_shown: bool,
    pub details_button: String,
}

/// Lo que se ve en lugar de una explicación.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placeholder {
    pub title: String,
    pub text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Screen {
    /// Debajo del nombre: cuántos programas hay, o qué le pasa al servicio.
    pub subtitle: String,
    pub rows: Vec<Line>,
    pub selected: Option<usize>,
    pub placeholder: Option<Placeholder>,
    /// Algo que hay que saber, encima de la explicación.
    pub notice: Option<String>,
    pub detail: Option<Detail>,
}

/// Lo que la ventana recuerda.
#[derive(Debug, Default)]
pub struct Browser {
    /// Lo último que dio el servicio.
    history: Option<History>,
    down: Option<Down>,
    search: String,
    /// El que ha elegido el usuario, o el pedido al abrir. Si no se ve, se enseña `kept`.
    selected: Option<BlockId>,
    /// El que se está enseñando: un bloqueo que llega no lo cambia bajo el cursor, que el botón de silenciar
    /// actúa sobre él (F-30594b319b). Si tampoco se ve, el primero.
    kept: Option<BlockId>,
    /// Se ha pedido uno que aún no se ha encontrado.
    wanted: Option<BlockId>,
    mute_failed: bool,
    details: bool,
}

impl Browser {
    /// `wanted`: el bloqueo que sale elegido (el de un aviso).
    pub fn new(wanted: Option<BlockId>) -> Self {
        Self {
            selected: wanted,
            wanted,
            ..Self::default()
        }
    }

    /// Lo que ha dado el servicio. Si no contesta, se queda lo que ya había.
    pub fn loaded(&mut self, history: Result<History, Down>) {
        match history {
            Ok(mut history) => {
                history
                    .entries
                    .sort_by_key(|entry| std::cmp::Reverse(entry.id));
                self.down = None;
                self.history = Some(history);
                self.keep();
            }
            Err(down) => self.down = Some(down),
        }
    }

    /// Se pide otro bloqueo con la ventana abierta.
    pub fn open(&mut self, wanted: Option<BlockId>) {
        if let Some(wanted) = wanted {
            self.search.clear();
            self.selected = Some(wanted);
            self.wanted = Some(wanted);
            self.keep();
        }
    }

    pub fn search(&mut self, text: &str) {
        text.clone_into(&mut self.search);
        self.mute_failed = false;
        self.keep();
    }

    pub fn search_text(&self) -> &str {
        &self.search
    }

    pub fn select(&mut self, id: BlockId) {
        self.selected = Some(id);
        self.wanted = None;
        self.mute_failed = false;
        self.keep();
    }

    /// Las flechas: `by` filas arriba o abajo de lo que se ve.
    pub fn step(&mut self, by: i32) {
        let shown = self.shown();
        let Some(at) = self.chosen(&shown) else {
            return;
        };
        let to = at.saturating_add_signed(by as isize).min(shown.len() - 1);
        let id = shown[to].id;
        self.select(id);
    }

    pub fn toggle_details(&mut self) {
        self.details = !self.details;
    }

    pub fn mute_failed(&mut self) {
        self.mute_failed = true;
    }

    /// Lo que pide el botón de silenciar: a quién y si silenciarlo (`true`) o dejar de hacerlo.
    pub fn mute_change(&self) -> Option<(BlockId, bool)> {
        let shown = self.shown();
        let entry = shown.get(self.chosen(&shown)?)?;
        (self.down.is_none() && entry.diagnosis.program.nt_path.is_some())
            .then_some((entry.id, !entry.muted))
    }

    fn entries(&self) -> &[BlockEntry] {
        self.history.as_ref().map_or(&[], |h| &h.entries)
    }

    /// Los que pasan la búsqueda: todas sus palabras, en cualquier dato.
    fn shown(&self) -> Vec<&BlockEntry> {
        let words: Vec<String> = self
            .search
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        self.entries()
            .iter()
            .filter(|entry| {
                if words.is_empty() {
                    return true;
                }
                let text = searchable(&entry.diagnosis);
                words.iter().all(|word| text.contains(word))
            })
            .collect()
    }

    /// La posición del elegido en lo que se ve.
    fn chosen(&self, shown: &[&BlockEntry]) -> Option<usize> {
        let at = |id: Option<BlockId>| shown.iter().position(|entry| Some(entry.id) == id);
        at(self.selected)
            .or_else(|| at(self.kept))
            .or((!shown.is_empty()).then_some(0))
    }

    /// Anota el que se enseña.
    fn keep(&mut self) {
        let shown = self.shown();
        self.kept = self.chosen(&shown).map(|i| shown[i].id);
    }

    /// La pantalla en el idioma `lang`. `when` escribe una hora como la del usuario.
    pub fn view(&self, lang: Lang, when: &dyn Fn(UtcTime) -> String) -> Screen {
        let shown = self.shown();
        let selected = self.chosen(&shown);
        let rows = shown.iter().map(|entry| line(entry, lang, when)).collect();
        let down = self
            .down
            .map(|down| texts::status(crate::state::Status::Down(down), lang));
        let subtitle = down.clone().unwrap_or_else(|| match &self.history {
            None => texts::status(crate::state::Status::Connecting, lang),
            Some(history) => words::blocked_programs(lang, programs(&history.entries)),
        });
        let placeholder = self.placeholder(lang, shown.is_empty());
        let detail = selected.and_then(|i| shown.get(i)).map(|entry| {
            let options = TextOptions {
                details: self.details,
                ..TextOptions::default()
            };
            let mute = (self.down.is_none() && entry.diagnosis.program.nt_path.is_some())
                .then(|| words::mute(lang, entry.muted).to_owned());
            Detail {
                id: entry.id,
                times: words::times(
                    lang,
                    entry.count,
                    &when(entry.first_seen),
                    &when(entry.last_seen),
                ),
                explanation: explanation(&entry.diagnosis, lang, &options),
                mute,
                details_shown: self.details,
                details_button: words::details(lang, self.details).to_owned(),
            }
        });
        Screen {
            subtitle,
            rows,
            selected,
            placeholder,
            notice: self.notice(lang, down),
            detail,
        }
    }

    fn placeholder(&self, lang: Lang, nothing_shown: bool) -> Option<Placeholder> {
        if !nothing_shown {
            return None;
        }
        let (title, text) = match (&self.history, self.down) {
            (_, Some(down)) if self.entries().is_empty() => (
                texts::status(crate::state::Status::Down(down), lang),
                words::what_to_do(lang, down).to_owned(),
            ),
            (None, _) => (
                texts::status(crate::state::Status::Connecting, lang),
                String::new(),
            ),
            (Some(_), _) if self.entries().is_empty() => (
                words::no_blocks(lang).to_owned(),
                words::no_blocks_yet(lang).to_owned(),
            ),
            _ => (
                words::nothing_found(lang, &display_text(&self.search)),
                String::new(),
            ),
        };
        Some(Placeholder { title, text })
    }

    fn notice(&self, lang: Lang, down: Option<String>) -> Option<String> {
        if self.mute_failed {
            return Some(words::mute_failed(lang).to_owned());
        }
        let history = self.history.as_ref()?;
        if let Some(down) = down.filter(|_| !history.entries.is_empty()) {
            return Some(words::last_seen(lang, &down));
        }
        let gone = self
            .wanted
            .is_some_and(|id| history.entries.iter().all(|entry| entry.id != id));
        if gone {
            Some(words::gone(lang).to_owned())
        } else if history.truncated {
            Some(words::truncated(lang, history.entries.len()))
        } else if history.skipped > 0 {
            Some(words::skipped(lang, history.skipped))
        } else {
            None
        }
    }
}

/// Cuántos programas distintos hay: uno puede tener varios bloqueos, por causas distintas.
fn programs(entries: &[BlockEntry]) -> usize {
    let mut seen = HashSet::new();
    entries
        .iter()
        .filter(|entry| match &entry.diagnosis.program.nt_path {
            Some(path) => seen.insert(app_id_key(path)),
            None => true,
        })
        .count()
}

/// Nombres y rutas los escriben otros: se limpian antes de enseñarlos (I34).
fn line(entry: &BlockEntry, lang: Lang, when: &dyn Fn(UtcTime) -> String) -> Line {
    let program = &entry.diagnosis.program;
    let exe = program.exe_name.as_deref().map(display_text);
    let title = program
        .name
        .as_deref()
        .map(display_text)
        .filter(|name| !name.trim().is_empty())
        .or_else(|| exe.clone())
        .unwrap_or_else(|| words::unnamed(lang, program.package_sid.is_some()).to_owned());
    let exe = exe
        .filter(|exe| !exe.eq_ignore_ascii_case(&title))
        .unwrap_or_default();
    let when = when(entry.last_seen);
    let count = words::count(lang, entry.count);
    let mut accessible = [title.as_str(), &exe, &when, &count]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    if entry.muted {
        accessible.push_str(", ");
        accessible.push_str(words::muted(lang));
    }
    Line {
        id: entry.id,
        title,
        exe,
        when,
        count,
        muted: entry.muted,
        accessible,
    }
}

/// Todo lo que se puede buscar de un bloqueo, en minúsculas.
fn searchable(diagnosis: &Diagnosis) -> String {
    let program = &diagnosis.program;
    let publisher = match &program.identity {
        Some(IdentityStatus::Known(identity)) => {
            let company = identity.version.as_ref().and_then(|v| v.company.as_deref());
            let signer = match &identity.signature {
                Signature::Valid { signer, .. } => signer.as_deref(),
                _ => None,
            };
            [company, signer]
        }
        _ => [None, None],
    };
    let owner = diagnosis.owner.as_ref();
    [
        program.name.as_deref(),
        program.exe_name.as_deref(),
        program.path.as_deref().or(program.nt_path.as_deref()),
        diagnosis.filter.as_ref().map(|f| f.name.as_str()),
        diagnosis.provider.as_ref().map(|p| p.name.as_str()),
        owner.map(|o| o.name.text(Lang::Es)),
        owner.map(|o| o.name.text(Lang::En)),
    ]
    .into_iter()
    .chain(publisher)
    .flatten()
    .collect::<Vec<_>>()
    .join("\n")
    .to_lowercase()
}

#[cfg(test)]
mod tests;
