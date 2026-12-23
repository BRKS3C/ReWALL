//! Junta el historial y los avisos: es lo que escucha lo que vigila el servicio, y a quien preguntará el pipe.

use std::marker::PhantomData;
use std::time::Instant;

use rewall_diag::{Diagnosis, DropGroup, HistoryStatus};
use rewall_ipc::{BlockEntry, BlockId, ChangeRequest, HistoryPage, PageLimit, Refusal};
use rewall_model::UtcTime;

use crate::alerts::{Alerts, Blocked, Delivery};
use crate::history::{History, Owner, Viewer};
use crate::protected::Protected;
use crate::watch::{Health, Listener};

/// El reloj de los avisos y quien los recibe, en un solo hilo.
type Now<'a> = Box<dyn Fn() -> Instant + 'a>;
type Deliver<'a> = Box<dyn FnMut(Delivery) + 'a>;

/// El que se comparte entre el hilo que vigila y los del pipe.
pub type SharedDesk =
    Desk<'static, Box<dyn Fn() -> Instant + Send>, Box<dyn FnMut(Delivery) + Send>>;

pub struct Desk<'a, N = Now<'a>, D = Deliver<'a>> {
    history: History,
    alerts: Alerts,
    protected: Protected,
    now: N,
    deliver: D,
    lifetime: PhantomData<&'a ()>,
}

impl SharedDesk {
    /// Como [`Desk::new`], para varios hilos.
    pub fn shared(
        history: History,
        alerts: Alerts,
        protected: Protected,
        now: impl Fn() -> Instant + Send + 'static,
        deliver: impl FnMut(Delivery) + Send + 'static,
    ) -> Self {
        Self {
            history,
            alerts,
            protected,
            now: Box::new(now),
            deliver: Box::new(deliver),
            lifetime: PhantomData,
        }
    }
}

impl<'a> Desk<'a> {
    /// `now` es el reloj de los avisos y `deliver` recibe cada uno cuando toca.
    pub fn new(
        history: History,
        alerts: Alerts,
        protected: Protected,
        now: impl Fn() -> Instant + 'a,
        deliver: impl FnMut(Delivery) + 'a,
    ) -> Self {
        Self {
            history,
            alerts,
            protected,
            now: Box::new(now),
            deliver: Box::new(deliver),
            lifetime: PhantomData,
        }
    }
}

impl<N: Fn() -> Instant, D: FnMut(Delivery)> Desk<'_, N, D> {
    /// Como [`History::page`], marcando lo que `user`, que es quien pregunta, ha silenciado.
    pub fn page(
        &self,
        viewer: &Viewer,
        user: &str,
        from: Option<BlockId>,
        limit: PageLimit,
    ) -> HistoryPage {
        let mut page = self.history.page(viewer, from, limit);
        for entry in &mut page.entries {
            let program = entry.diagnosis.program.nt_path.as_deref();
            entry.muted = program.is_some_and(|path| self.alerts.is_muted(user, path));
        }
        page
    }

    /// El bloqueo de un aviso, si sigue ahí y `viewer` lo puede ver.
    pub fn entry(&self, viewer: &Viewer, user: &str, id: BlockId) -> Option<BlockEntry> {
        let one = PageLimit::new(1)?;
        let mut page = self.page(viewer, user, Some(id), one);
        page.entries.pop().filter(|entry| entry.id == id)
    }

    /// Si `user` ha silenciado el programa de esa ruta NT.
    pub fn is_muted(&self, user: &str, program: &str) -> bool {
        self.alerts.is_muted(user, program)
    }

    pub fn status(&self) -> HistoryStatus {
        self.history.status()
    }

    /// Un cambio que pide `user`, ya comprobado.
    pub fn change(&mut self, user: &str, change: ChangeRequest) -> Result<(), Refusal> {
        match change {
            ChangeRequest::Mute { program } => self.alerts.mute(user, &program),
            ChangeRequest::Unmute { program } => {
                self.alerts.unmute(user, &program);
                Ok(())
            }
        }
    }

    /// Escribe lo que falte. Al parar el servicio.
    pub fn close(&mut self) {
        self.history.close();
        self.alerts.close();
    }
}

impl<N: Fn() -> Instant, D: FnMut(Delivery)> Listener for Desk<'_, N, D> {
    fn explained(&mut self, group: &DropGroup, diagnosis: Diagnosis) -> Option<BlockId> {
        let program = diagnosis.program.nt_path.as_deref();
        let owner = Owner::of(group.latest.user_sid.as_deref(), program);
        let protected = program.is_some_and(|path| self.protected.contains(path));
        let (id, new) = self.history.record_block(group, &diagnosis)?;
        let blocked = Blocked {
            id,
            new,
            owner,
            diagnosis: &diagnosis,
            protected,
        };
        self.alerts.blocked(&blocked, (self.now)());
        Some(id)
    }

    fn repeated(&mut self, id: BlockId, time: UtcTime) -> bool {
        let known = self.history.repeated(id, time);
        if known {
            self.alerts.repeated(id, (self.now)());
        } else {
            self.alerts.forget(id);
        }
        known
    }

    fn tick(&mut self) {
        self.history.tick();
        for delivery in self.alerts.due((self.now)()) {
            (self.deliver)(delivery);
        }
    }

    fn health(&mut self, _: &Health) {}
}

#[cfg(test)]
mod tests;
