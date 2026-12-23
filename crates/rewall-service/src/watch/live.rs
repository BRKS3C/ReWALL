//! El sistema de verdad: WFP, el reloj y el servicio de Windows.

use std::time::{Duration, Instant};

use rewall_model::{Filter, SystemProbe, WfpReason, WfpSnapshot};
use rewall_sys::LiveProbe;
use rewall_sys::service::{Host, ServiceError};
use rewall_sys::wfp::{self, Engine, EventSource};

use super::{System, Wfp};
use crate::collection;
use crate::protected::Protected;

#[derive(Debug, Clone)]
pub struct LiveSystem<'a> {
    host: &'a Host,
    protected: Protected,
}

impl<'a> LiveSystem<'a> {
    pub fn new(host: &'a Host) -> Self {
        Self {
            host,
            protected: Protected::of_this_pc(),
        }
    }
}

impl System for LiveSystem<'_> {
    fn connect(&self) -> Result<Box<dyn Wfp + '_>, WfpReason> {
        Ok(Box::new(Engine::open()?))
    }

    fn probe(&self) -> &dyn SystemProbe {
        &LiveProbe
    }

    fn protected(&self) -> Protected {
        self.protected.clone()
    }

    fn note_collection_was_off(&self) -> Result<(), ServiceError> {
        collection::note_was_off(self.host.name())
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn wait_stop(&self, limit: Duration) -> bool {
        self.host.wait_stop(limit)
    }
}

impl Wfp for Engine {
    fn is_collecting(&self) -> Result<Option<bool>, WfpReason> {
        Ok(self.event_collection_status()?.is_collecting())
    }

    fn start_collecting(&self) -> Result<(), WfpReason> {
        Ok(self.set_event_collection(true)?)
    }

    /// Con su propia sesión: si BFE se cae, se pierden las dos.
    fn subscribe(&self) -> Result<Box<dyn EventSource>, WfpReason> {
        Ok(Box::new(wfp::subscribe()?))
    }

    fn snapshot(&self) -> Result<WfpSnapshot, WfpReason> {
        Ok(self.snapshot()?)
    }

    fn filter_by_id(&self, filter_id: u64) -> Result<Option<Filter>, WfpReason> {
        Ok(self.filter_by_id(filter_id)?)
    }
}
