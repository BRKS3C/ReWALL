//! A quién le toca cada aviso, y lo que espera a que alguien lo recoja.
//!
//! - **Cada uno, a las sesiones de su usuario** (D19): los del sistema, a todas, y los de programa
//!   desconocido, solo al administrador.
//! - **Sin la interfaz conectada queda pendiente.** Otro programa del mismo usuario que se suscriba
//!   recibe una copia, pero no se lo quita a la interfaz.
//! - **Aquí solo se guardan números de bloqueos**: la explicación se lee del historial al mandarlo, con lo
//!   que lleve entonces. Así un cliente que no lee no ocupa casi nada.
//! - **Todo con tope, por usuario**: ninguno echa lo pendiente de otro.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rewall_ipc::BlockId;

use crate::alerts::{Alert, Delivery};
use crate::history::Owner;

/// Los avisos que esperan a que los lea una conexión.
const MAX_QUEUED: usize = 64;
/// Los que se guardan pendientes de cada dueño.
const MAX_PENDING: usize = 16;
/// Los dueños con algo pendiente: de sobra para las cuentas de un PC.
const MAX_OWNERS: usize = 64;
/// Los usuarios que ya han recogido un aviso del sistema.
const MAX_SEEN: usize = 64;

/// Un aviso, por los números de sus bloqueos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Item {
    Show(BlockId),
    Update(BlockId),
    Many { blocks: Vec<BlockId>, more: u64 },
}

#[cfg(test)]
impl Item {
    fn bytes(&self) -> usize {
        let blocks = match self {
            Self::Many { blocks, .. } => blocks.len(),
            Self::Show(_) | Self::Update(_) => 0,
        };
        size_of::<Self>() + blocks * size_of::<BlockId>()
    }
}

#[derive(Debug, Clone)]
pub(super) struct Queued {
    to: Owner,
    pub(super) item: Item,
}

/// Una conexión suscrita.
struct Seat {
    user: String,
    admin: bool,
    ui: bool,
    queue: VecDeque<Queued>,
}

impl Seat {
    fn receives(&self, to: &Owner) -> bool {
        match to {
            Owner::User(user) => self.user == *user,
            Owner::System => true,
            Owner::Unknown => self.admin,
        }
    }
}

struct Waiting {
    item: Item,
    /// Cuándo llegó, para saber qué dueño lleva más sin novedades.
    order: u64,
    /// De los del sistema: los usuarios cuya interfaz ya lo ha recogido.
    seen: Vec<String>,
}

#[derive(Default)]
struct State {
    closed: bool,
    next_seat: u64,
    order: u64,
    seats: BTreeMap<u64, Seat>,
    pending: BTreeMap<Owner, VecDeque<Waiting>>,
}

impl State {
    fn keep(&mut self, to: Owner, item: Item) {
        self.order += 1;
        let waiting = Waiting {
            item,
            order: self.order,
            seen: Vec::new(),
        };
        push(self.pending.entry(to).or_default(), waiting, MAX_PENDING);
        while self.pending.len() > MAX_OWNERS {
            let stalest = self
                .pending
                .iter()
                .min_by_key(|(_, queue)| queue.back().map_or(0, |w| w.order))
                .map(|(owner, _)| owner.clone());
            let Some(stalest) = stalest else { return };
            self.pending.remove(&stalest);
        }
    }
}

/// Al final, y fuera los más antiguos que no quepan.
fn push<T>(queue: &mut VecDeque<T>, value: T, max: usize) {
    queue.push_back(value);
    while queue.len() > max {
        queue.pop_front();
    }
}

#[derive(Default)]
pub struct Hub {
    state: Mutex<State>,
    changed: Condvar,
}

impl Hub {
    /// Lo más que ocupa todo lo que espera salir, con todas las conexiones llenas.
    pub const MAX_BYTES: usize = 1024 * 1024;

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Un aviso que acaba de salir. No espera a nadie.
    pub fn post(&self, delivery: Delivery) {
        let item = match delivery.alert {
            Alert::Show(named) => Item::Show(named.id),
            Alert::Update(named) => Item::Update(named.id),
            Alert::Many { blocks, more } => Item::Many {
                blocks: blocks.iter().map(|named| named.id).collect(),
                more,
            },
        };
        let to = delivery.to;
        let mut state = self.lock();
        let mut shown = false;
        for seat in state.seats.values_mut() {
            if seat.receives(&to) {
                let queued = Queued {
                    to: to.clone(),
                    item: item.clone(),
                };
                push(&mut seat.queue, queued, MAX_QUEUED);
                shown |= seat.ui;
            }
        }
        // Una cuenta que sube no es un aviso: si nadie vio el original, saldrá ya con ella.
        if !shown && !matches!(item, Item::Update(_)) {
            state.keep(to, item);
        }
        drop(state);
        self.changed.notify_all();
    }

    /// Apunta una conexión y le da lo pendiente de su usuario. `ui`: es la interfaz de ReWALL, y lo que
    /// recoge deja de estar pendiente.
    pub(super) fn subscribe(&self, user: &str, admin: bool, ui: bool) -> u64 {
        let mut state = self.lock();
        let mut queue = VecDeque::new();
        let mine = [
            Some(Owner::User(user.to_owned())),
            admin.then_some(Owner::Unknown),
        ];
        for owner in mine.into_iter().flatten() {
            let queued = |w: &Waiting| Queued {
                to: owner.clone(),
                item: w.item.clone(),
            };
            if ui {
                if let Some(waiting) = state.pending.remove(&owner) {
                    queue.extend(waiting.iter().map(queued));
                }
            } else if let Some(waiting) = state.pending.get(&owner) {
                queue.extend(waiting.iter().map(queued));
            }
        }
        if let Some(system) = state.pending.get_mut(&Owner::System) {
            for waiting in system {
                if waiting.seen.iter().any(|seen| seen == user) {
                    continue;
                }
                queue.push_back(Queued {
                    to: Owner::System,
                    item: waiting.item.clone(),
                });
                if ui && waiting.seen.len() < MAX_SEEN {
                    waiting.seen.push(user.to_owned());
                }
            }
        }
        state.next_seat += 1;
        let seat = state.next_seat;
        state.seats.insert(
            seat,
            Seat {
                user: user.to_owned(),
                admin,
                ui,
                queue,
            },
        );
        seat
    }

    /// El siguiente aviso de una conexión. Espera como mucho `limit`; `None` si no llega ninguno o si
    /// se ha cerrado.
    pub(super) fn next(&self, seat: u64, limit: Duration) -> Option<Queued> {
        let (mut state, _) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |state| {
                !state.closed && state.seats.get(&seat).is_some_and(|s| s.queue.is_empty())
            })
            .unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return None;
        }
        state.seats.get_mut(&seat)?.queue.pop_front()
    }

    /// Un aviso que no se pudo mandar.
    pub(super) fn give_back(&self, seat: u64, queued: Queued) {
        if let Some(seat) = self.lock().seats.get_mut(&seat) {
            seat.queue.push_front(queued);
        }
    }

    /// Se ha ido. Lo que la interfaz no llegó a recibir vuelve a quedar pendiente.
    pub(super) fn unsubscribe(&self, seat: u64) {
        let mut state = self.lock();
        let Some(gone) = state.seats.remove(&seat) else {
            return;
        };
        if !gone.ui {
            return;
        }
        for queued in gone.queue {
            // Una cuenta al día no es un aviso: no se guarda.
            let update = matches!(queued.item, Item::Update(_));
            let other = state.seats.values().any(|s| s.ui && s.receives(&queued.to));
            if update || other {
                continue;
            }
            if queued.to != Owner::System {
                state.keep(queued.to, queued.item);
                continue;
            }
            // Los del sistema siguen pendientes: solo hay que olvidar que este usuario lo recogió.
            for waiting in state.pending.entry(Owner::System).or_default() {
                if waiting.item == queued.item {
                    waiting.seen.retain(|seen| *seen != gone.user);
                }
            }
        }
    }

    /// Despierta a todos para que terminen.
    pub(super) fn close(&self) {
        self.lock().closed = true;
        self.changed.notify_all();
    }

    /// Lo que ocupa todo lo que espera salir.
    #[cfg(test)]
    pub(super) fn queued_bytes(&self) -> usize {
        let state = self.lock();
        let queued = state.seats.values().flat_map(|s| &s.queue);
        let pending = state.pending.values().flatten();
        queued.map(|q| q.item.bytes()).sum::<usize>()
            + pending.map(|w| w.item.bytes()).sum::<usize>()
    }
}
