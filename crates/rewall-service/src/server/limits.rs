//! Lo que puede costar lo que se le pide al servicio: cualquier programa de la sesión puede preguntar.

use std::cell::Cell;
use std::collections::HashMap;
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

/// Un solo trabajo caro a la vez: preguntar mucho no ocupa más que un núcleo ni frena a quien vigila.
#[derive(Default)]
pub(super) struct Slot {
    busy: Mutex<bool>,
    freed: Condvar,
}

impl Slot {
    /// `None` si sigue ocupado pasado `limit`.
    pub(super) fn acquire(&self, limit: Duration) -> Option<Turn<'_>> {
        let (mut busy, _) = self
            .freed
            .wait_timeout_while(lock(&self.busy), limit, |busy| *busy)
            .unwrap_or_else(PoisonError::into_inner);
        if *busy {
            return None;
        }
        *busy = true;
        Some(Turn(self))
    }
}

/// El turno, que se suelta solo.
pub(super) struct Turn<'a>(&'a Slot);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        *lock(&self.0.busy) = false;
        self.0.freed.notify_one();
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
