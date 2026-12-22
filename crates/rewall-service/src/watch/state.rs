//! Lo que se sabe del estado de WFP. Leerlo entero cuesta, así que no se lee en cada descarte: solo antes de
//! explicar uno, si lo leído tiene más de [`TTL`] o le falta un filtro.
//!
//! De un filtro que no está en lo leído puede ser que ya no exista (caso G) o que sea nuevo. La hora del
//! descarte y la de la lectura no bastan para saberlo, porque el reloj del PC puede cambiar: se pregunta por
//! él. Mientras BFE no se reinicia, el `filterId` de un filtro que ya no existe no se vuelve a usar.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use rewall_diag::DropGroup;
use rewall_model::{SnapshotParts, WfpReason, WfpSnapshot};

use super::Wfp;

/// Lo que vale lo leído para explicar un descarte: otros filtros, subcapas y proveedores pueden cambiar.
const TTL: Duration = Duration::from_secs(60);

/// Los filtros que se añaden uno a uno a lo leído. Los demás se quedan sin guardar hasta que se lee entero.
const MAX_ASKED: usize = 256;

/// Los filtros que ya no existen que se recuerdan, para no volver a preguntar.
const MAX_GONE: usize = 4096;

pub(super) struct State {
    snapshot: WfpSnapshot,
    /// Cuándo se leyó. `None` si solo quedan las capas.
    read_at: Option<Instant>,
    /// Los filtros añadidos después: de ellos no se ha leído su subcapa ni su proveedor.
    asked: HashSet<u64>,
    gone: HashSet<u64>,
}

impl State {
    pub(super) fn read(wfp: &dyn Wfp, now: Instant) -> Result<Self, WfpReason> {
        Ok(Self {
            snapshot: wfp.snapshot()?,
            read_at: Some(now),
            asked: HashSet::new(),
            gone: HashSet::new(),
        })
    }

    /// Siempre tiene las capas, que no cambian: basta para separar el ruido.
    pub(super) fn snapshot(&self) -> &WfpSnapshot {
        &self.snapshot
    }

    /// Si lo leído basta para explicar un bloqueo.
    pub(super) fn is_enough_for(&self, group: &DropGroup, now: Instant) -> bool {
        let filter_id = group.latest.filter_id();
        self.is_fresh(now)
            && self.knows(group)
            && filter_id.is_none_or(|id| !self.asked.contains(&id))
    }

    fn is_fresh(&self, now: Instant) -> bool {
        self.read_at
            .is_some_and(|at| now.saturating_duration_since(at) < TTL)
    }

    /// Vuelve a leer el estado. Los filtros de `keep`, los de los descartes por explicar, no se pierden
    /// aunque ya no existan.
    pub(super) fn refresh(
        &mut self,
        wfp: &dyn Wfp,
        now: Instant,
        keep: impl Iterator<Item = u64>,
    ) -> Result<(), WfpReason> {
        let mut snapshot = wfp.snapshot()?;
        for filter_id in keep {
            snapshot.keep_filter(&self.snapshot, filter_id);
        }
        self.snapshot = snapshot;
        self.read_at = Some(now);
        self.asked.clear();
        Ok(())
    }

    /// Suelta la memoria de lo leído si ya no vale, y se queda con las capas.
    pub(super) fn forget_if_old(&mut self, now: Instant) {
        if self.read_at.is_some() && !self.is_fresh(now) {
            self.snapshot = WfpSnapshot::new(SnapshotParts {
                layers: self.snapshot.layers().to_vec(),
                ..SnapshotParts::default()
            });
            self.read_at = None;
            self.asked.clear();
        }
    }

    /// Si el filtro de un descarte que acaba de llegar ya no existe. Si existe y es nuevo, se guarda.
    pub(super) fn is_gone(&mut self, wfp: &dyn Wfp, filter_id: u64) -> Result<bool, WfpReason> {
        if self.snapshot.filter_by_id(filter_id).is_some() {
            return Ok(false);
        }
        if self.gone.contains(&filter_id) {
            return Ok(true);
        }
        let Some(filter) = wfp.filter_by_id(filter_id)? else {
            if self.gone.len() >= MAX_GONE {
                self.gone.clear();
            }
            self.gone.insert(filter_id);
            return Ok(true);
        };
        if self.asked.len() < MAX_ASKED {
            self.asked.insert(filter_id);
            self.snapshot.add_filter(filter);
        }
        Ok(false)
    }

    /// Si se puede explicar sin preguntar nada más.
    pub(super) fn knows(&self, group: &DropGroup) -> bool {
        group.key.gone.is_some()
            || group.latest.filter_id().is_none_or(|id| {
                self.snapshot.filter_by_id(id).is_some() || self.gone.contains(&id)
            })
    }
}
