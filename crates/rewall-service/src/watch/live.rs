//! El sistema de verdad: WFP, el reloj y el servicio de Windows.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant, SystemTime};

use rewall_model::{Filter, SystemProbe, UtcTime, WfpReason, WfpSnapshot};
use rewall_sys::LiveProbe;
use rewall_sys::service::{Host, ServiceError};
use rewall_sys::wfp::{self, Engine, EventSource};

use super::{Identified, Identifier, Request, System, Wfp, identify};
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

    fn identifier(&self) -> Box<dyn Identifier + '_> {
        Box::new(Worker::new())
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

    fn utc_now(&self) -> UtcTime {
        UtcTime::from_system_time(SystemTime::now())
    }

    fn wait_stop(&self, limit: Duration) -> bool {
        self.host.wait_stop(limit)
    }
}

/// Lee las identidades en un hilo propio. Si no lo hay, las lee cuando se le piden. Al soltarlo no se espera
/// al hilo: puede estar leyendo un archivo grande y el servicio tiene que poder parar.
struct Worker {
    requests: Sender<Request>,
    results: Receiver<Identified>,
    asked: Option<Request>,
}

impl Worker {
    fn new() -> Self {
        let (requests, inbox) = mpsc::channel::<Request>();
        let (outbox, results) = mpsc::channel();
        // Si no se puede crear, los canales quedan cerrados y `finished` lee él.
        let _ = std::thread::Builder::new()
            .name("identidades".to_owned())
            .spawn(move || {
                for request in inbox {
                    if outbox.send(read(&request)).is_err() {
                        break;
                    }
                }
            });
        Self {
            requests,
            results,
            asked: None,
        }
    }
}

fn read(request: &Request) -> Identified {
    let start = Instant::now();
    let mut done = identify(&LiveProbe, request);
    done.took = start.elapsed();
    done
}

impl Identifier for Worker {
    fn start(&mut self, request: Request) {
        self.asked = Some(request.clone());
        let _ = self.requests.send(request);
    }

    fn finished(&mut self, limit: Duration) -> Option<Identified> {
        match self.results.recv_timeout(limit) {
            Ok(done) => {
                self.asked = None;
                Some(done)
            }
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => self.asked.take().map(|asked| read(&asked)),
        }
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

#[cfg(test)]
mod tests {
    use rewall_model::SystemProbe;

    use super::*;

    #[test]
    fn el_hilo_lee_la_identidad_y_responde() {
        let exe = std::env::current_exe().expect("se sabe");
        let request = Request {
            nt_path: LiveProbe.dos_to_nt_path(&exe).expect("tiene ruta NT"),
            since: UtcTime::from_system_time(std::time::SystemTime::now()),
            seen: LiveProbe.file_stamp(&exe).ok(),
        };
        let mut worker = Worker::new();
        worker.start(request);
        assert!(worker.finished(Duration::from_secs(60)).is_some());
        assert!(worker.finished(Duration::ZERO).is_none());
    }
}
