//! El historial de bloqueos (R13, R17), que sobrevive a un reinicio.
//!
//! - **Una entrada por usuario, programa y causa**, con las veces y la primera y la última: no se guarda cada
//!   descarte. La explicación es la última. Otro archivo en la misma ruta, con otra identidad, es otro programa.
//! - **En varios archivos** `history-<n>.jsonl`, con una línea JSON por bloqueo ([`record`]). En memoria solo
//!   está el índice: una explicación se lee del disco cuando se pide. Se escribe por tandas ([`BATCH`]): si se va
//!   la luz, se pierde como mucho la última. Una línea a medias o corrupta se salta y se cuenta.
//! - **30 días o 10 MB** (D21). Cada archivo es de un solo usuario y se empieza otro cada día. Si no cabe algo, se
//!   va el archivo más antiguo del usuario que más ocupa: ninguno puede echar lo de otro llenándolo de programas
//!   inventados (`THREAT-MODEL.md`, P1). Lo que ya no vale de un archivo (un bloqueo que se ha vuelto a escribir
//!   en otro) se quita cuando es más de la mitad.
//! - **Sin disco** (lleno, o con una carpeta que no es de ReWALL) sigue en memoria, con tope, y se dice
//!   ([`History::status`]).
//! - **Cada usuario ve solo lo suyo y lo del sistema** (D19): [`Viewer`].
//! - **El reloj puede ir hacia atrás**: lo que queda en el futuro no caduca, y el orden es el de llegada, no el
//!   de las horas.

mod record;
mod storage;

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasher as _, RandomState};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use rewall_diag::{Diagnosis, DropGroup, HistoryProblem, HistoryStatus};
use rewall_ipc::{BlockEntry, BlockId, HistoryPage, PageLimit};
use rewall_model::{FolderProblem, UtcTime};

use crate::watch::{Health, Listener};
pub use record::Owner;
use record::{BlockLine, Cause, Line, MAX_LINE, Times};
pub use storage::Storage;
use storage::disk_reason;
pub(crate) use storage::{folder_of, of_service, remove};

/// Lo más que se salta, al azar, entre dos números si el reloj no ha pasado del último.
const MAX_JUMP: u64 = 1 << 16;

/// Lo que ocupan todos los archivos juntos, como mucho (D21).
const MAX_BYTES: usize = 10_000_000;

/// Lo que se guarda un bloqueo desde la última vez (D21).
const MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Cuándo se empieza otro archivo. Con el tiempo, para que lo caducado no espere a que se llene; y pequeños, para
/// que al faltar sitio no se vaya mucho de golpe.
const FILE_BYTES: usize = 512 * 1024;
const FILE_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// El sitio que se deja libre: lo más que se escribe de una vez, o lo que ocupa un archivo mientras se rehace.
const ROOM: usize = FILE_BYTES + MAX_LINE + 1024;

/// Lo que tarda como mucho en escribirse un bloqueo. Un programa que reintenta sin parar cuesta una línea corta
/// cada vez.
const BATCH: Duration = Duration::from_secs(60);

/// Con esto por escribir no se espera más: una ráfaga no ocupa la memoria mientras tanto.
const EARLY_BYTES: usize = 256 * 1024;

/// Lo más que se guarda en memoria si no se puede escribir.
const MAX_MEMORY: usize = 2 * 1024 * 1024;

/// Cada cuánto se mira qué ha caducado, aunque no haya nada nuevo.
const TIDY_EVERY: Duration = Duration::from_secs(60 * 60);

/// La hora del PC, que puede cambiar.
pub type Clock = Box<dyn Fn() -> UtcTime + Send + Sync>;

/// Quién pregunta (D19). Lo dice Windows, nunca el que pregunta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Viewer {
    /// Un administrador elevado: lo ve todo.
    Administrator,
    /// El usuario con ese SID: lo de sus programas y lo del sistema.
    User(String),
}

impl Viewer {
    fn sees(&self, owner: &Owner) -> bool {
        match (self, owner) {
            (Self::Administrator, _) | (Self::User(_), Owner::System) => true,
            (Self::User(viewer), Owner::User(user)) => viewer == user,
            (Self::User(_), Owner::Unknown) => false,
        }
    }
}

pub struct History {
    disk: Option<Arc<dyn Storage>>,
    clock: Clock,
    problem: Option<HistoryProblem>,
    /// Por su número, que crece siempre ([`History::new_id`]).
    blocks: BTreeMap<u64, Block>,
    /// El número del bloqueo de cada [`Cause`], por un resumen de ella: la ruta de un programa puede ser larguísima.
    by_cause: HashMap<u64, u64>,
    next_id: u64,
    /// Lo que se suma a la hora en los números nuevos: lo que el reloj ha retrocedido ([`History::new_id`]).
    ahead: u64,
    /// La hora del PC al arrancar o al dar el último número.
    clock_seen: u64,
    files: BTreeMap<u64, LogFile>,
    next_file: u64,
    /// En qué archivo se escribe lo de cada usuario. Al arrancar se empieza otro: el último puede estar cortado.
    current: HashMap<Owner, Current>,
    /// Los bytes de las líneas que están en memoria.
    in_memory: usize,
    /// Desde cuándo hay algo sin escribir.
    pending_since: Option<UtcTime>,
    tidied_at: UtcTime,
    damaged: u64,
    lost: u64,
    hasher: RandomState,
}

struct Block {
    owner: Owner,
    cause: u64,
    times: Times,
    /// Las que ya están en su línea o detrás de ella.
    written: Times,
    line: Place,
}

/// Dónde está la línea de un bloqueo.
enum Place {
    Memory(Vec<u8>),
    Disk { file: u64, from: u64, len: usize },
}

impl Block {
    fn is_pending(&self) -> bool {
        matches!(self.line, Place::Memory(_)) || self.times != self.written
    }

    fn in_memory(&self) -> usize {
        match &self.line {
            Place::Memory(line) => line.len(),
            Place::Disk { .. } => 0,
        }
    }

    fn file(&self) -> Option<u64> {
        match self.line {
            Place::Memory(_) => None,
            Place::Disk { file, .. } => Some(file),
        }
    }
}

struct LogFile {
    owner: Owner,
    bytes: usize,
    /// No se pudo leer al arrancar, así que no se sabe qué lleva: no se borra por parecer vacío.
    unread: bool,
}

#[derive(Clone, Copy)]
struct Current {
    file: u64,
    since: UtcTime,
}

/// Lo que se va a añadir a un archivo.
#[derive(Default)]
struct Batch {
    bytes: Vec<u8>,
    blocks: Vec<Added>,
}

/// Lo que se escribe de un bloqueo.
struct Added {
    id: u64,
    times: Times,
    /// Si va entero, dónde empieza su línea y cuánto mide.
    line: Option<(usize, usize)>,
}

fn file_name(number: u64) -> String {
    format!("history-{number}.jsonl")
}

/// El número de un archivo del historial, o `None` si ese no es su nombre.
fn file_number(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("history-")?.strip_suffix(".jsonl")?;
    let number = digits.parse().ok()?;
    // Solo como los escribe ReWALL: sin ceros delante ni signo.
    (file_name(number) == name).then_some(number)
}

fn offset(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// Si ha pasado ese tiempo. También si el reloj ha ido hacia atrás: no se sabe cuánto ha pasado, y es mejor no
/// esperar.
fn passed(since: UtcTime, limit: Duration, now: UtcTime) -> bool {
    now < since || is_older(since, limit, now)
}

/// Si es de hace más de ese tiempo. Lo que está en el futuro, no.
fn is_older(time: UtcTime, limit: Duration, now: UtcTime) -> bool {
    let limit = limit.as_nanos() / 100;
    u128::from(now.0.saturating_sub(time.0)) >= limit
}

impl History {
    /// Lee lo que haya en la carpeta. Sin ella, solo en memoria.
    pub fn open(disk: Result<Arc<dyn Storage>, FolderProblem>, clock: Clock) -> Self {
        let now = clock();
        let (disk, problem) = match disk {
            Ok(disk) => (Some(disk), None),
            Err(why) => (None, Some(HistoryProblem::Folder { why })),
        };
        let mut history = Self {
            disk,
            clock,
            problem,
            blocks: BTreeMap::new(),
            by_cause: HashMap::new(),
            next_id: 0,
            ahead: 0,
            clock_seen: now.0,
            files: BTreeMap::new(),
            next_file: 1,
            current: HashMap::new(),
            in_memory: 0,
            pending_since: None,
            tidied_at: now,
            damaged: 0,
            lost: 0,
            hasher: RandomState::new(),
        };
        if let Some(disk) = history.disk.clone() {
            match history.load(&*disk) {
                Ok(()) => {
                    history.forget_old(now);
                    history.make_room(&*disk);
                    history.tidy(&*disk, now);
                }
                // Sin saber qué archivos hay, se podría escribir encima de uno: solo en memoria.
                Err(error) => {
                    history.disk = None;
                    history.problem = Some(problem_of(&error));
                }
            }
        }
        let last = history.blocks.last_key_value().map_or(0, |(id, _)| *id);
        history.next_id = last.saturating_add(1);
        if history.files.values().any(|file| file.unread) {
            // No se sabe qué números lleva: se deja sitio de sobra.
            history.next_id = history.next_id.max(now.0).saturating_add(1 << 32);
        }
        history.ahead = history.next_id.saturating_sub(now.0);
        history
    }

    /// Cómo está, para `rewall status`.
    pub fn status(&self) -> HistoryStatus {
        HistoryStatus {
            problem: self.problem.clone(),
            damaged: self.damaged,
            lost: self.lost,
        }
    }

    /// Guarda un bloqueo recién explicado, o lo suma al que ya hay por la misma causa. `None` si no cabe.
    pub fn record(&mut self, group: &DropGroup, diagnosis: &Diagnosis) -> Option<BlockId> {
        self.record_block(group, diagnosis).map(|(id, _)| id)
    }

    /// Como [`Self::record`], y dice si es la primera vez que tiene esa entrada.
    pub(crate) fn record_block(
        &mut self,
        group: &DropGroup,
        diagnosis: &Diagnosis,
    ) -> Option<(BlockId, bool)> {
        let now = (self.clock)();
        let user = group.latest.user_sid.as_deref();
        let owner = Owner::of(user, diagnosis.program.nt_path.as_deref());
        let cause = self.hasher.hash_one(Cause::of(&owner, diagnosis));
        let mut times = Times {
            count: group.count,
            first: group.first_seen,
            last: group.last_seen,
        };
        let known = self.by_cause.get(&cause).copied();
        if let Some(block) = known.and_then(|id| self.blocks.get(&id)) {
            times = block.times.plus(times, now);
        }
        let id = known.unwrap_or_else(|| self.new_id(now));
        let line = Line::Block(Box::new(BlockLine {
            id,
            user: user.map(Cow::Borrowed),
            times,
            diagnosis: Cow::Borrowed(diagnosis),
        }));
        let Some(line) = line.encode() else {
            self.lost = self.lost.saturating_add(1);
            return None;
        };
        self.next_id = self.next_id.max(id.saturating_add(1));
        self.insert(
            id,
            Block {
                owner,
                cause,
                times,
                written: times,
                line: Place::Memory(line),
            },
        );
        self.pending_since.get_or_insert(now);
        self.trim_memory();
        let kept = self.blocks.contains_key(&id);
        kept.then_some((BlockId(id), known.is_none()))
    }

    /// El número de un bloqueo nuevo: la hora, en unidades de 100 ns, más lo que el reloj haya retrocedido. Así
    /// entre dos de un usuario solo se ve el tiempo que ha pasado, y no cuántos de otros ha habido en medio. Si son
    /// del mismo instante, un salto al azar.
    ///
    /// No se reutiliza aunque se haya borrado todo o no se haya llegado a guardar, porque el reloj ya es otro: un
    /// aviso de antes llevaría a otro bloqueo.
    fn new_id(&mut self, now: UtcTime) -> u64 {
        let back = self.clock_seen.saturating_sub(now.0);
        self.ahead = self.ahead.saturating_add(back);
        self.clock_seen = now.0;
        let jump = self.hasher.hash_one(self.next_id) % MAX_JUMP;
        let time = now.0.saturating_add(self.ahead);
        time.max(self.next_id.saturating_add(jump))
    }

    /// Un bloqueo se ha repetido. `false` si ya no está.
    pub fn repeated(&mut self, id: BlockId, time: UtcTime) -> bool {
        let Some(block) = self.blocks.get_mut(&id.0) else {
            return false;
        };
        let now = (self.clock)();
        let once = Times {
            count: 1,
            first: time,
            last: time,
        };
        block.times = block.times.plus(once, now);
        self.pending_since.get_or_insert(now);
        true
    }

    /// Escribe si toca. Hay que llamarla a menudo: si no toca, no cuesta nada.
    pub fn tick(&mut self) {
        let now = (self.clock)();
        let late = self
            .pending_since
            .is_some_and(|since| passed(since, BATCH, now));
        let much = self.in_memory >= EARLY_BYTES && self.problem.is_none();
        if late || much || passed(self.tidied_at, TIDY_EVERY, now) {
            self.flush(now);
        }
    }

    /// Escribe lo que falte. Al parar el servicio.
    pub fn close(&mut self) {
        self.flush((self.clock)());
    }

    /// Los bloqueos que puede ver `viewer`, del número más alto al más bajo, desde `from` incluido. Si ese no está
    /// o no es suyo, desde el siguiente.
    pub fn page(&self, viewer: &Viewer, from: Option<BlockId>, limit: PageLimit) -> HistoryPage {
        let unreadable = Cell::new(0u32);
        let from = from.map_or(u64::MAX, |id| id.0);
        let visible = self
            .blocks
            .range(..=from)
            .rev()
            .filter(|(_, block)| viewer.sees(&block.owner));
        let entries = visible.filter_map(|(id, block)| {
            let Some(diagnosis) = self.diagnosis(*id, block) else {
                unreadable.set(unreadable.get().saturating_add(1));
                return None;
            };
            Some(BlockEntry {
                id: BlockId(*id),
                diagnosis,
                count: block.times.count,
                first_seen: block.times.first,
                last_seen: block.times.last,
                // Lo pone el prompt 27.
                muted: false,
            })
        });
        let mut page = HistoryPage::fill(limit, entries);
        page.skipped = page.skipped.saturating_add(unreadable.get());
        page
    }

    fn diagnosis(&self, id: u64, block: &Block) -> Option<Diagnosis> {
        let line = match &block.line {
            Place::Memory(line) => Cow::Borrowed(line.as_slice()),
            Place::Disk { file, from, len } => {
                let disk = self.disk.as_ref()?;
                Cow::Owned(disk.read_at(&file_name(*file), *from, *len).ok()?)
            }
        };
        match Line::decode(&line)? {
            Line::Block(line) if line.id == id => Some(line.diagnosis.into_owned()),
            _ => None,
        }
    }

    // --- El índice ---

    fn insert(&mut self, id: u64, block: Block) {
        self.in_memory += block.in_memory();
        self.by_cause.insert(block.cause, id);
        if let Some(old) = self.blocks.insert(id, block) {
            self.in_memory = self.in_memory.saturating_sub(old.in_memory());
        }
    }

    fn remove(&mut self, id: u64) {
        let Some(block) = self.blocks.remove(&id) else {
            return;
        };
        self.in_memory = self.in_memory.saturating_sub(block.in_memory());
        if self.by_cause.get(&block.cause) == Some(&id) {
            self.by_cause.remove(&block.cause);
        }
    }

    fn remove_all(&mut self, which: impl Fn(&Block) -> bool) {
        let out = self.blocks.iter().filter(|(_, block)| which(block));
        for id in out.map(|(id, _)| *id).collect::<Vec<_>>() {
            self.remove(id);
        }
    }

    fn forget_old(&mut self, now: UtcTime) {
        self.remove_all(|block| is_older(block.times.last, MAX_AGE, now));
    }

    /// Si no se puede escribir, salen los de hace más tiempo del usuario que más ocupa.
    fn trim_memory(&mut self) {
        while self.in_memory > MAX_MEMORY {
            let mut used: HashMap<&Owner, usize> = HashMap::new();
            for block in self.blocks.values() {
                *used.entry(&block.owner).or_default() += block.in_memory();
            }
            let most = used.into_iter().max_by_key(|(_, bytes)| *bytes);
            let oldest = most.and_then(|(owner, _)| {
                self.blocks
                    .iter()
                    .filter(|(_, block)| block.in_memory() > 0 && block.owner == *owner)
                    .min_by_key(|(id, block)| (block.times.last, **id))
                    .map(|(id, _)| *id)
            });
            let Some(oldest) = oldest else { return };
            self.remove(oldest);
            self.lost = self.lost.saturating_add(1);
        }
    }

    // --- Leer ---

    fn load(&mut self, disk: &dyn Storage) -> io::Result<()> {
        let names = disk.names()?;
        let mut numbers: Vec<u64> = names.iter().filter_map(|name| file_number(name)).collect();
        // Del más antiguo al más nuevo: de un bloqueo que está en varios vale lo último.
        numbers.sort_unstable();
        self.next_file = numbers.last().map_or(1, |last| last.saturating_add(1));
        for number in numbers {
            let bytes = disk.read(&file_name(number));
            let mut file = LogFile {
                owner: Owner::Unknown,
                bytes: bytes.as_ref().map_or(0, Vec::len),
                unread: bytes.is_err(),
            };
            match bytes {
                Ok(bytes) => file.owner = self.load_file(number, &bytes),
                Err(_) => self.damaged = self.damaged.saturating_add(1),
            }
            self.files.insert(number, file);
        }
        Ok(())
    }

    /// Devuelve de quién es.
    fn load_file(&mut self, number: u64, bytes: &[u8]) -> Owner {
        let mut owner = None;
        let mut from = 0;
        for line in bytes.split_inclusive(|byte| *byte == b'\n') {
            let start = from;
            from += line.len();
            if line.trim_ascii().is_empty() {
                continue;
            }
            match Line::decode(line) {
                Some(Line::Block(block)) => {
                    let app = block.diagnosis.program.nt_path.as_deref();
                    let of = Owner::of(block.user.as_deref(), app);
                    owner.get_or_insert_with(|| of.clone());
                    let cause = self.hasher.hash_one(Cause::of(&of, &block.diagnosis));
                    let place = Place::Disk {
                        file: number,
                        from: offset(start),
                        len: line.len(),
                    };
                    let block = (block.id, block.times);
                    self.insert(
                        block.0,
                        Block {
                            owner: of,
                            cause,
                            times: block.1,
                            written: block.1,
                            line: place,
                        },
                    );
                }
                Some(Line::Again { id, times }) => {
                    // Si no está, su línea se había perdido.
                    if let Some(block) = self.blocks.get_mut(&id)
                        && block.file() == Some(number)
                    {
                        (block.times, block.written) = (times, times);
                    }
                }
                None => self.damaged = self.damaged.saturating_add(1),
            }
        }
        owner.unwrap_or(Owner::Unknown)
    }

    // --- Escribir ---

    fn flush(&mut self, now: UtcTime) {
        self.pending_since = None;
        self.tidied_at = now;
        self.forget_old(now);
        let Some(disk) = self.disk.clone() else {
            return;
        };
        let written = self.write_pending(&*disk, now);
        self.problem = written.err().map(|error| problem_of(&error));
        if self.problem.is_some() {
            self.pending_since = Some(now);
        }
        self.tidy(&*disk, now);
    }

    fn write_pending(&mut self, disk: &dyn Storage, now: UtcTime) -> io::Result<()> {
        let mut pending: BTreeMap<Owner, Vec<u64>> = BTreeMap::new();
        for (id, block) in &self.blocks {
            if block.is_pending() {
                pending.entry(block.owner.clone()).or_default().push(*id);
            }
        }
        for (owner, ids) in pending {
            let mut batch = Batch::default();
            for id in ids {
                let file = self.file_for(&owner, now);
                self.add_to(&mut batch, disk, file, id);
                let written = self.files.get(&file).map_or(0, |file| file.bytes);
                if written + batch.bytes.len() >= FILE_BYTES {
                    self.append(disk, &owner, file, std::mem::take(&mut batch))?;
                }
            }
            if !batch.blocks.is_empty() {
                let file = self.file_for(&owner, now);
                self.append(disk, &owner, file, batch)?;
            }
        }
        Ok(())
    }

    /// El archivo en el que se escribe lo de un usuario: otro, si el que había está lleno o es de ayer.
    fn file_for(&mut self, owner: &Owner, now: UtcTime) -> u64 {
        if let Some(current) = self.current.get(owner) {
            let bytes = self.files.get(&current.file).map_or(0, |file| file.bytes);
            if bytes < FILE_BYTES && !passed(current.since, FILE_AGE, now) {
                return current.file;
            }
        }
        let file = self.next_file;
        self.next_file = self.next_file.saturating_add(1);
        let current = Current { file, since: now };
        self.current.insert(owner.clone(), current);
        file
    }

    /// Añade lo que falta por escribir de un bloqueo. Todo lo suyo va en el mismo archivo: si su línea está en
    /// otro, se copia.
    fn add_to(&mut self, batch: &mut Batch, disk: &dyn Storage, file: u64, id: u64) {
        let Some(block) = self.blocks.get(&id) else {
            return;
        };
        let times = block.times;
        let line = match &block.line {
            Place::Memory(line) => Some(Cow::Borrowed(line)),
            Place::Disk { file: its, .. } if *its == file => None,
            Place::Disk {
                file: its,
                from,
                len,
            } => match disk.read_at(&file_name(*its), *from, *len) {
                Ok(line) if line.last() == Some(&b'\n') => Some(Cow::Owned(line)),
                // Ya no se puede leer. Si se repite, se vuelve a explicar.
                _ => {
                    self.damaged = self.damaged.saturating_add(1);
                    return self.remove(id);
                }
            },
        };
        let copied = line.is_some() && block.file().is_some();
        let place = line.as_ref().map(|line| (batch.bytes.len(), line.len()));
        if let Some(line) = line {
            batch.bytes.extend_from_slice(&line);
        }
        // La línea copiada lleva las veces de cuando se escribió.
        if copied || times != block.written {
            batch
                .bytes
                .extend(Line::Again { id, times }.encode().unwrap_or_default());
        }
        batch.blocks.push(Added {
            id,
            times,
            line: place,
        });
    }

    fn append(
        &mut self,
        disk: &dyn Storage,
        owner: &Owner,
        number: u64,
        batch: Batch,
    ) -> io::Result<()> {
        let end = self.files.get(&number).map_or(0, |file| file.bytes);
        let result = disk.write_at(&file_name(number), offset(end), &batch.bytes);
        // Aunque falle, puede haberse creado: cuenta desde ya. La próxima vez se escribe encima de lo que quedara.
        let file = self.files.entry(number).or_insert_with(|| LogFile {
            owner: owner.clone(),
            bytes: 0,
            unread: false,
        });
        result?;
        file.bytes += batch.bytes.len();
        for added in batch.blocks {
            self.is_written(&added, number, end);
        }
        self.make_room(disk);
        Ok(())
    }

    /// Un bloqueo ya está en `file`, en lo que se añadió a partir de `base`.
    fn is_written(&mut self, added: &Added, file: u64, base: usize) {
        let Some(block) = self.blocks.get_mut(&added.id) else {
            return;
        };
        block.written = added.times;
        if let Some((from, len)) = added.line {
            self.in_memory = self.in_memory.saturating_sub(block.in_memory());
            let from = offset(base + from);
            block.line = Place::Disk { file, from, len };
        }
    }

    /// Deja sitio para lo siguiente ([`ROOM`]).
    fn make_room(&mut self, disk: &dyn Storage) {
        while self.files.values().map(|file| file.bytes).sum::<usize>() > MAX_BYTES - ROOM {
            let mut used: BTreeMap<&Owner, (usize, u64)> = BTreeMap::new();
            for (number, file) in &self.files {
                used.entry(&file.owner).or_insert((0, *number)).0 += file.bytes;
            }
            let most = used.into_values().max_by_key(|(bytes, _)| *bytes);
            let Some((_, oldest)) = most else { return };
            self.remove_all(|block| block.file() == Some(oldest));
            if !self.remove_file(disk, oldest) {
                return;
            }
        }
    }

    /// `false` si no se deja: se vuelve a intentar.
    fn remove_file(&mut self, disk: &dyn Storage, number: u64) -> bool {
        match disk.remove(&file_name(number)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => false,
            _ => {
                self.files.remove(&number);
                self.current.retain(|_, current| current.file != number);
                true
            }
        }
    }

    /// Borra los archivos en los que ya no queda nada, y rehace uno de los que tienen más de la mitad de sobra.
    fn tidy(&mut self, disk: &dyn Storage, now: UtcTime) {
        self.current
            .retain(|_, current| !passed(current.since, FILE_AGE, now));
        let open: HashSet<u64> = self.current.values().map(|current| current.file).collect();
        let mut used: HashMap<u64, usize> = HashMap::new();
        for block in self.blocks.values() {
            if let Place::Disk { file, len, .. } = block.line {
                *used.entry(file).or_default() += len;
            }
        }
        let closed = self
            .files
            .iter()
            .filter(|(number, file)| !file.unread && !open.contains(number));
        let (mut empty, mut half) = (Vec::new(), None);
        for (number, file) in closed {
            match used.get(number) {
                None => empty.push(*number),
                Some(bytes) if bytes * 2 < file.bytes => half = half.or(Some(*number)),
                Some(_) => {}
            }
        }
        for number in empty {
            self.remove_file(disk, number);
        }
        if let Some(number) = half {
            // Si no se puede, sigue el que había y se intenta otra vez.
            let _ = self.rewrite(disk, number);
        }
    }

    /// Deja en un archivo solo lo que vale.
    fn rewrite(&mut self, disk: &dyn Storage, number: u64) -> io::Result<()> {
        let old = disk.read(&file_name(number))?;
        let mut batch = Batch::default();
        for (id, block) in &self.blocks {
            let Place::Disk { file, from, len } = block.line else {
                continue;
            };
            if file != number {
                continue;
            }
            let from = usize::try_from(from).map_err(|_| io::ErrorKind::InvalidData)?;
            let line = old.get(from..from.saturating_add(len));
            let line = line.ok_or(io::ErrorKind::UnexpectedEof)?;
            let start = batch.bytes.len();
            batch.bytes.extend_from_slice(line);
            let (id, times) = (*id, block.times);
            batch
                .bytes
                .extend(Line::Again { id, times }.encode().unwrap_or_default());
            batch.blocks.push(Added {
                id,
                times,
                line: Some((start, len)),
            });
        }
        disk.replace(&file_name(number), &batch.bytes)?;
        if let Some(file) = self.files.get_mut(&number) {
            file.bytes = batch.bytes.len();
        }
        for added in batch.blocks {
            self.is_written(&added, number, 0);
        }
        Ok(())
    }
}

fn problem_of(error: &io::Error) -> HistoryProblem {
    HistoryProblem::Disk {
        reason: disk_reason(error),
    }
}

/// Lo que se vigila va al historial.
impl Listener for History {
    fn explained(&mut self, group: &DropGroup, diagnosis: Diagnosis) -> Option<BlockId> {
        self.record(group, &diagnosis)
    }

    fn repeated(&mut self, id: BlockId, time: UtcTime) -> bool {
        self.repeated(id, time)
    }

    fn tick(&mut self) {
        self.tick();
    }

    fn health(&mut self, _: &Health) {}
}

#[cfg(test)]
mod tests;
