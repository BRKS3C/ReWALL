//! Cuándo avisar (R14, R15). Aquí no se enseña nada: dice qué avisos salen, a quién y cuándo.
//!
//! - **Un aviso por entrada del historial** (usuario, programa y causa, D27), la primera vez. Si sigue, se pone
//!   al día ([`Alert::Update`]), como mucho cada [`UPDATE_EVERY`], sin otro aviso.
//! - **Se espera [`GATHER`]** antes de sacarlo, para juntar los que llegan a la vez: hasta [`ALONE`], cada uno;
//!   más, un resumen.
//! - **[`PER_MINUTE`] avisos por minuto a cada usuario**, de todos los programas juntos; lo que pasa de ahí
//!   espera y sale junto. Cada usuario tiene los suyos (D19): los programas de uno no gastan los de otro.
//! - **Nadie esconde el de otro** inventando programas: el resumen nombra primero lo instalado
//!   ([`crate::Protected`]) y, del resto, uno de cada editor antes que el segundo de ninguno.
//! - **Los bloqueos de entrada no avisan** (D28): quedan en el historial.
//! - **Lo que no se ha avisado se recuerda** ([`state`]): para no perderlo al reiniciar y para cuando se quite
//!   el silencio. Lo avisado no se repite.
//! - **Silenciar** es de cada usuario. De un bloqueo del sistema, que se avisa a todos, lo filtra quien lo
//!   entrega, con [`Alerts::is_muted`].

mod state;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rewall_diag::{Diagnosis, IdentityStatus, app_id_key, is_inbound_block};
use rewall_ipc::{BlockId, ProgramPath, Refusal};
use rewall_model::Signature;

use crate::history::{Owner, Storage};
use state::{State, Unalerted};

/// Lo que se guarda de los avisos, junto al historial.
pub const STATE_FILE: &str = "alerts.json";

/// Cuánto se espera para juntar los que llegan a la vez: apenas se nota, y un programa que abre varios
/// procesos da un solo aviso.
const GATHER: Duration = Duration::from_secs(2);
/// Hasta cuántos salen cada uno por su lado.
const ALONE: usize = 2;
/// Los avisos por minuto a un usuario: más, no le da tiempo a leerlos.
const PER_MINUTE: usize = 3;
const MINUTE: Duration = Duration::from_secs(60);
/// Cada cuánto, como mucho, se pone al día la cuenta de un aviso.
const UPDATE_EVERY: Duration = Duration::from_secs(60);
/// Los que se nombran en un resumen; los demás, solo se cuentan.
const MAX_NAMED: usize = 32;
/// Los que esperan de un usuario, y lo que ocupan sus programas (R35). Los que no caben, del último de la
/// fila, van a la cuenta del resumen.
const MAX_PENDING: usize = 256;
const MAX_PENDING_BYTES: usize = 256 * 1024;
/// Los que ya se han contado y no han cabido: para no contarlos otra vez hasta que salga su resumen.
const MAX_COUNTED: usize = 1024;
/// Los avisos dados de los que aún se pone al día la cuenta, y lo que ocupan sus programas.
const MAX_SHOWN: usize = 256;
const MAX_SHOWN_BYTES: usize = 256 * 1024;
/// Cada cuánto, como mucho, se escribe lo que se guarda.
const SAVE_EVERY: Duration = Duration::from_secs(10);
/// El nombre de un editor, cortado: viene de un certificado de fuera.
const MAX_PUBLISHER: usize = 128;

/// Un bloqueo que acaba de entrar en el historial.
pub struct Blocked<'a> {
    pub id: BlockId,
    /// La primera vez que el historial tiene esa entrada.
    pub new: bool,
    pub owner: Owner,
    pub diagnosis: &'a Diagnosis,
    /// Si el programa está instalado ([`crate::Protected`]).
    pub protected: bool,
}

/// Un bloqueo al que se refiere un aviso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub id: BlockId,
    /// La clave de su programa ([`app_id_key`]), para silenciarlo.
    pub program: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Alert {
    /// Enseñar este bloqueo.
    Show(Named),
    /// El aviso que ya se dio, con más veces: se pone al día sin volver a enseñarlo.
    Update(Named),
    /// Varios a la vez, en un solo aviso.
    Many { blocks: Vec<Named>, more: u64 },
}

/// Un aviso y para quién: los de [`Owner::User`], a sus sesiones; los de [`Owner::System`], a todas; los de
/// [`Owner::Unknown`], solo a un administrador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub to: Owner,
    pub alert: Alert,
}

/// El orden en el resumen: lo instalado primero; después, cuántos de su editor tenía delante; y por llegada.
type Rank = (bool, usize, u64);

struct Pending {
    id: u64,
    program: String,
    publisher: Option<String>,
}

/// Lo que espera salir para un usuario, y lo que ya ha salido.
struct Channel {
    pending: BTreeMap<Rank, Pending>,
    /// Lo que ocupan sus programas.
    bytes: usize,
    /// Cuántos esperan de cada editor.
    publishers: HashMap<Option<String>, usize>,
    /// Los que no han cabido, y sus números.
    more: u64,
    counted: Vec<u64>,
    /// Desde cuándo espera el primero.
    since: Instant,
    /// Los avisos del último minuto.
    sent: VecDeque<Instant>,
}

impl Channel {
    fn new(now: Instant) -> Self {
        Self {
            pending: BTreeMap::new(),
            bytes: 0,
            publishers: HashMap::new(),
            more: 0,
            counted: Vec::new(),
            since: now,
            sent: VecDeque::new(),
        }
    }

    fn is_waiting(&self) -> bool {
        !self.pending.is_empty() || self.more > 0
    }

    fn left(&mut self, out: &Pending) {
        self.bytes = self.bytes.saturating_sub(out.program.len());
        if let Some(count) = self.publishers.get_mut(&out.publisher) {
            *count = count.saturating_sub(1);
        }
    }
}

struct Shown {
    owner: Owner,
    program: String,
    /// Cuándo se mandó la última vez.
    sent: Instant,
    /// Si se ha repetido desde entonces.
    changed: bool,
}

pub struct Alerts {
    disk: Option<Arc<dyn Storage>>,
    state: State,
    channels: BTreeMap<Owner, Channel>,
    /// Los que esperan en algún canal.
    queued: HashSet<u64>,
    shown: BTreeMap<u64, Shown>,
    arrivals: u64,
    saved_at: Option<Instant>,
}

impl Alerts {
    /// Con lo que haya en la carpeta del historial. Sin ella, solo en memoria.
    pub fn open(disk: Option<Arc<dyn Storage>>) -> Self {
        let state = disk.as_deref().map(State::load).unwrap_or_default();
        Self {
            disk,
            state,
            channels: BTreeMap::new(),
            queued: HashSet::new(),
            shown: BTreeMap::new(),
            arrivals: 0,
            saved_at: None,
        }
    }

    pub fn blocked(&mut self, blocked: &Blocked<'_>, now: Instant) {
        if is_inbound_block(blocked.diagnosis) {
            return;
        }
        let program = &blocked.diagnosis.program;
        if blocked.new
            && let Some(path) = program.nt_path.as_deref()
        {
            let block = Unalerted {
                owner: blocked.owner.clone(),
                program: app_id_key(path),
                publisher: publisher_of(program.identity.as_ref()),
                protected: blocked.protected,
            };
            self.state.remember(blocked.id.0, block);
        }
        self.repeated(blocked.id, now);
    }

    /// Un bloqueo del historial se ha repetido.
    pub fn repeated(&mut self, id: BlockId, now: Instant) {
        let id = id.0;
        if let Some(shown) = self.shown.get_mut(&id) {
            shown.changed = true;
            return;
        }
        if self.queued.contains(&id) {
            return;
        }
        let Some(block) = self.state.waiting(id) else {
            return;
        };
        if let Owner::User(user) = &block.owner
            && self.state.is_muted(user, &block.program)
        {
            return;
        }
        let block = block.clone();
        self.queue(id, block, now);
    }

    /// El historial ya no tiene ese bloqueo.
    pub fn forget(&mut self, id: BlockId) {
        self.state.forget(id.0);
        self.shown.remove(&id.0);
        self.drop_pending(|_, pending| pending.id == id.0);
    }

    fn queue(&mut self, id: u64, block: Unalerted, now: Instant) {
        let channel = self
            .channels
            .entry(block.owner)
            .or_insert_with(|| Channel::new(now));
        if !channel.is_waiting() {
            channel.since = now;
        }
        let ahead = channel
            .publishers
            .entry(block.publisher.clone())
            .or_default();
        self.arrivals += 1;
        let rank = (!block.protected, *ahead, self.arrivals);
        *ahead += 1;
        let pending = Pending {
            id,
            program: block.program,
            publisher: block.publisher,
        };
        channel.bytes += pending.program.len();
        channel.pending.insert(rank, pending);
        self.queued.insert(id);
        while channel.pending.len() > MAX_PENDING || channel.bytes > MAX_PENDING_BYTES {
            let Some((_, out)) = channel.pending.pop_last() else {
                return;
            };
            channel.left(&out);
            channel.more = channel.more.saturating_add(1);
            // No se da por avisado: si sigue, sale en otro resumen.
            if channel.counted.len() < MAX_COUNTED {
                channel.counted.push(out.id);
            } else {
                self.queued.remove(&out.id);
            }
        }
    }

    /// Los avisos que tocan ahora. Hay que llamarla a menudo.
    pub fn due(&mut self, now: Instant) -> Vec<Delivery> {
        let mut out = Vec::new();
        for (owner, channel) in &mut self.channels {
            while channel
                .sent
                .front()
                .is_some_and(|at| now.saturating_duration_since(*at) >= MINUTE)
            {
                channel.sent.pop_front();
            }
            let free = PER_MINUTE.saturating_sub(channel.sent.len());
            let gathered = now.saturating_duration_since(channel.since) >= GATHER;
            if !channel.is_waiting() || !gathered || free == 0 {
                continue;
            }
            let alone = channel.more == 0 && channel.pending.len() <= ALONE.min(free);
            let pending = std::mem::take(&mut channel.pending);
            channel.publishers.clear();
            channel.bytes = 0;
            for id in pending
                .values()
                .map(|one| one.id)
                .chain(channel.counted.drain(..))
            {
                self.queued.remove(&id);
            }
            let named = |one: &Pending| Named {
                id: BlockId(one.id),
                program: one.program.clone(),
            };
            let mut send = |alert| {
                let to = owner.clone();
                out.push(Delivery { to, alert });
            };
            if alone {
                for one in pending.into_values() {
                    self.state.forget(one.id);
                    channel.sent.push_back(now);
                    send(Alert::Show(named(&one)));
                    let shown = Shown {
                        owner: owner.clone(),
                        program: one.program,
                        sent: now,
                        changed: false,
                    };
                    self.shown.insert(one.id, shown);
                }
            } else {
                // Avisados son los que se nombran; los demás, si siguen, salen en otro.
                let blocks: Vec<Named> = pending.values().take(MAX_NAMED).map(named).collect();
                for block in &blocks {
                    self.state.forget(block.id.0);
                }
                let unnamed = pending.len().saturating_sub(blocks.len());
                let unnamed = u64::try_from(unnamed).unwrap_or(u64::MAX);
                let more = std::mem::take(&mut channel.more).saturating_add(unnamed);
                channel.sent.push_back(now);
                send(Alert::Many { blocks, more });
            }
        }
        self.channels
            .retain(|_, channel| channel.is_waiting() || !channel.sent.is_empty());
        let mut bytes: usize = self.shown.values().map(|shown| shown.program.len()).sum();
        while self.shown.len() > MAX_SHOWN || bytes > MAX_SHOWN_BYTES {
            let Some((_, out)) = self.shown.pop_first() else {
                break;
            };
            bytes -= out.program.len();
        }
        for (id, shown) in &mut self.shown {
            if shown.changed && now.saturating_duration_since(shown.sent) >= UPDATE_EVERY {
                (shown.changed, shown.sent) = (false, now);
                let named = Named {
                    id: BlockId(*id),
                    program: shown.program.clone(),
                };
                out.push(Delivery {
                    to: shown.owner.clone(),
                    alert: Alert::Update(named),
                });
            }
        }
        let late = self
            .saved_at
            .is_none_or(|at| now.saturating_duration_since(at) >= SAVE_EVERY);
        if late && self.state.dirty {
            self.saved_at = Some(now);
            self.save();
        }
        out
    }

    /// Quita lo que espera y cumpla `which`. Sigue sin avisar.
    fn drop_pending(&mut self, which: impl Fn(&Owner, &Pending) -> bool) {
        for (owner, channel) in &mut self.channels {
            let out: Vec<Rank> = channel
                .pending
                .iter()
                .filter(|(_, pending)| which(owner, pending))
                .map(|(rank, _)| *rank)
                .collect();
            for rank in out {
                if let Some(pending) = channel.pending.remove(&rank) {
                    channel.left(&pending);
                    self.queued.remove(&pending.id);
                }
            }
        }
    }

    /// No avisar a `user` de los bloqueos de ese programa. Falla si ya no caben más.
    pub fn mute(&mut self, user: &str, program: &ProgramPath) -> Result<(), Refusal> {
        let key = app_id_key(program.as_text());
        self.state.mute(user, &key)?;
        let owner = Owner::User(user.to_owned());
        self.drop_pending(|of, pending| *of == owner && pending.program == key);
        self.shown
            .retain(|_, shown| shown.owner != owner || shown.program != key);
        self.save();
        Ok(())
    }

    pub fn unmute(&mut self, user: &str, program: &ProgramPath) {
        self.state.unmute(user, &app_id_key(program.as_text()));
        self.save();
    }

    /// Si `user` ha silenciado el programa de esa ruta NT.
    pub fn is_muted(&self, user: &str, program: &str) -> bool {
        self.state.is_muted(user, &app_id_key(program))
    }

    fn save(&mut self) {
        if let Some(disk) = &self.disk {
            self.state.save(&**disk);
        }
    }

    /// Escribe lo que falte. Al parar el servicio.
    pub fn close(&mut self) {
        self.save();
    }
}

/// El editor de un programa con una firma válida.
fn publisher_of(identity: Option<&IdentityStatus>) -> Option<String> {
    let Some(IdentityStatus::Known(identity)) = identity else {
        return None;
    };
    let Signature::Valid { signer, .. } = &identity.signature else {
        return None;
    };
    let signer = signer.as_deref()?;
    Some(signer.chars().take(MAX_PUBLISHER).collect())
}

#[cfg(test)]
pub(crate) mod tests;
