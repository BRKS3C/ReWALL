//! Lo que puede costar lo que se le pide al servicio: cualquier programa de la sesión puede preguntar.

use std::cell::Cell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rewall_diag::app_id_key;
use rewall_model::{
    FileStamp, KnownFolder, ProbeError, ProbeReason, ProbeSubject, ProgramIdentity, ServiceState,
    SystemProbe, UninstallEntry,
};

/// Lo que puede gastar de golpe un usuario, con todas sus conexiones: explicar un programa o el estado
/// cuestan 5, y una página del historial, 1.
const CAPACITY: f64 = 40.0;
/// Lo que recupera por segundo.
const PER_SECOND: f64 = 4.0;
/// Los usuarios de los que se lleva la cuenta antes de olvidar a los que ya han recuperado todo.
const MAX_USERS: usize = 64;

struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn at(&self, now: Instant) -> f64 {
        let seconds = now.saturating_duration_since(self.at).as_secs_f64();
        (self.tokens + seconds * PER_SECOND).min(CAPACITY)
    }
}

/// El tope de peticiones de cada usuario.
#[derive(Default)]
pub(super) struct Budget(Mutex<HashMap<String, Bucket>>);

impl Budget {
    /// `false` si `user` ha pedido demasiado seguido.
    pub(super) fn take(&self, user: &str, cost: u8, now: Instant) -> bool {
        let mut users = lock(&self.0);
        if users.len() >= MAX_USERS {
            users.retain(|_, bucket| bucket.at(now) < CAPACITY);
        }
        let bucket = users.entry(user.to_owned()).or_insert(Bucket {
            tokens: CAPACITY,
            at: now,
        });
        bucket.tokens = bucket.at(now);
        bucket.at = now;
        let enough = bucket.tokens >= f64::from(cost);
        if enough {
            bucket.tokens -= f64::from(cost);
        }
        enough
    }
}

/// Un solo trabajo caro a la vez: preguntar mucho no ocupa más que un núcleo ni frena a quien vigila. Y se
/// reparte entre usuarios: lo primero de cada uno va antes que lo segundo de cualquiera (X-86d6b17711).
#[derive(Default)]
pub(super) struct Slot {
    queue: Mutex<Queue>,
    changed: Condvar,
}

#[derive(Default)]
struct Queue {
    /// El usuario que tiene el turno.
    running: Option<String>,
    arrived: u64,
    /// En el orden en que les toca: cuántas peticiones de su usuario tenían delante y cuándo llegó.
    waiting: BTreeMap<(usize, u64), String>,
}

impl Slot {
    /// `None` si pasado `limit` no le ha tocado a `user`.
    pub(super) fn acquire(&self, user: &str, limit: Duration) -> Option<Turn<'_>> {
        let mut queue = lock(&self.queue);
        let same = queue.waiting.values().chain(&queue.running);
        let ahead = same.filter(|other| other.as_str() == user).count();
        queue.arrived += 1;
        let place = (ahead, queue.arrived);
        queue.waiting.insert(place, user.to_owned());
        let mine = |queue: &Queue| {
            queue.running.is_none() && queue.waiting.keys().next() == Some(&place)
        };
        let (mut queue, _) = self
            .changed
            .wait_timeout_while(queue, limit, |queue| !mine(queue))
            .unwrap_or_else(PoisonError::into_inner);
        let taken = mine(&queue);
        let user = queue.waiting.remove(&place);
        if taken {
            queue.running = user;
        }
        // Ha cambiado quién es el primero.
        self.changed.notify_all();
        drop(queue);
        taken.then(|| Turn(self))
    }

    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        lock(&self.queue).waiting.len()
    }
}

/// El turno, que se suelta solo.
pub(super) struct Turn<'a>(&'a Slot);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        lock(&self.0.queue).running = None;
        self.0.changed.notify_all();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// La sonda con la que se contesta a un cliente: con un plazo, y sin tocar la ruta que él ha mandado.
///
/// Pasado el plazo no pregunta nada más: lo que falte queda "no se pudo comprobar", que nunca hace salir
/// a un dueño como "no instalado".
pub(super) struct Timed<'a> {
    pub(super) inner: &'a dyn SystemProbe,
    pub(super) now: &'a dyn Fn() -> Instant,
    pub(super) deadline: Instant,
    /// La clave ([`app_id_key`]) de la ruta que mandó el cliente. No se traduce, así que no se abre.
    pub(super) hidden: Option<String>,
    /// Si el plazo ha dejado algo sin preguntar: lo que salga no vale para otros.
    pub(super) cut: Cell<bool>,
}

impl Timed<'_> {
    fn in_time(&self, what: ProbeSubject) -> Result<(), ProbeError> {
        if (self.now)() < self.deadline {
            return Ok(());
        }
        self.cut.set(true);
        Err(ProbeError {
            what,
            reason: ProbeReason::TimeLimit,
        })
    }
}

impl SystemProbe for Timed<'_> {
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        self.in_time(ProbeSubject::AnyExists)?;
        self.inner.file_exists(path)
    }

    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        if self.hidden.as_deref() == Some(app_id_key(nt_path).as_str()) {
            return Ok(None);
        }
        self.in_time(ProbeSubject::AnyDosPath)?;
        self.inner.nt_to_dos_path(nt_path)
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        self.in_time(ProbeSubject::AnyService)?;
        self.inner.service_state(name)
    }

    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        self.in_time(ProbeSubject::InstalledPrograms)?;
        self.inner.uninstall_entries()
    }

    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        self.in_time(ProbeSubject::AnyFolder)?;
        self.inner.known_folder(folder)
    }

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        self.in_time(ProbeSubject::AnyIdentity)?;
        self.inner.program_identity(path)
    }

    fn file_stamp(&self, path: &Path) -> Result<Option<FileStamp>, ProbeError> {
        self.in_time(ProbeSubject::AnyIdentity)?;
        self.inner.file_stamp(path)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    /// X-86d6b17711: quien pide mucho no deja sin turno a los demás.
    #[test]
    fn quien_pide_mucho_no_acapara_el_turno() {
        let slot = Arc::new(Slot::default());
        let order = Arc::new(Mutex::new(Vec::new()));
        let running = slot.acquire("mallory", Duration::ZERO).expect("libre");
        // Mallory ya tiene varias esperando cuando llega la de Alice.
        let users = ["mallory", "mallory", "mallory", "alice", "mallory"];
        let threads: Vec<_> = (1..)
            .zip(users)
            .map(|(queued, user)| {
                let (slot, order) = (Arc::clone(&slot), Arc::clone(&order));
                let thread = thread::spawn({
                    let slot = Arc::clone(&slot);
                    move || {
                        let turn = slot.acquire(user, Duration::from_secs(10));
                        let _turn = turn.expect("le toca");
                        order.lock().unwrap().push(user);
                    }
                });
                while slot.waiting() < queued {
                    thread::yield_now();
                }
                thread
            })
            .collect();
        drop(running);
        for thread in threads {
            thread.join().expect("sin pánicos");
        }
        assert_eq!(order.lock().unwrap()[0], "alice");
    }

    #[test]
    fn quien_se_cansa_de_esperar_no_bloquea_a_nadie() {
        let slot = Slot::default();
        let running = slot.acquire("a", Duration::ZERO).expect("libre");
        assert!(slot.acquire("b", Duration::from_millis(20)).is_none());
        assert_eq!(slot.waiting(), 0);
        drop(running);
        assert!(slot.acquire("c", Duration::ZERO).is_some());
    }
}
