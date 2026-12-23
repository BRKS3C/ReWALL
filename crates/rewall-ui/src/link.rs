//! La conexión con el servicio: recibir sus avisos, rehacerla con esperas cada vez más largas si se corta
//! y comprobar de vez en cuando que sigue contestando.
//!
//! El servicio y el reloj son *traits*, para probarlo con falsos.

use std::time::{Duration, Instant};

use rewall_ipc::Notice;

use crate::state::{Down, Update, blocks_in};

/// La primera espera tras un corte. Cada intento sin suerte la dobla, hasta [`LAST_RETRY`].
pub const FIRST_RETRY: Duration = Duration::from_secs(1);
pub const LAST_RETRY: Duration = Duration::from_secs(30);
/// Lo que tiene que durar una conexión para que las esperas vuelvan a empezar: una que se cae nada más
/// abrirse no puede hacer que se insista sin parar.
pub const STEADY: Duration = Duration::from_secs(10);
/// Cada cuánto se comprueba que el servicio contesta.
pub const CHECK_EVERY: Duration = Duration::from_secs(30);

/// El servicio de ReWALL, visto desde la bandeja.
pub trait Service {
    type Notices: Notices;

    /// Abre la conexión de los avisos.
    fn subscribe(&self) -> Result<Self::Notices, Down>;

    /// Le pregunta algo barato, en una conexión aparte y con un plazo.
    fn ping(&self) -> Result<(), Down>;
}

/// Una conexión suscrita.
pub trait Notices {
    /// El siguiente aviso, que puede tardar días.
    fn next(&mut self) -> Result<Notice, Down>;
}

pub trait Timer {
    fn now(&self) -> Instant;

    /// Espera `limit`. `true`: hay que dejarlo.
    fn wait(&self, limit: Duration) -> bool;
}

/// Sigue los avisos del servicio hasta que `timer` diga que hay que dejarlo, contando lo que pasa y
/// entregando a `notify` cada aviso.
pub fn follow(
    service: &impl Service,
    timer: &impl Timer,
    report: &mut dyn FnMut(Update),
    notify: &mut dyn FnMut(&Notice),
) {
    let mut retry = FIRST_RETRY;
    loop {
        let down = match service.subscribe() {
            Ok(mut notices) => {
                let since = timer.now();
                report(Update::Subscribed);
                let down = loop {
                    match notices.next() {
                        Ok(notice) => {
                            match blocks_in(&notice) {
                                0 => {}
                                blocks => report(Update::Blocks(blocks)),
                            }
                            notify(&notice);
                        }
                        Err(down) => break down,
                    }
                };
                if timer.now().saturating_duration_since(since) >= STEADY {
                    retry = FIRST_RETRY;
                }
                down
            }
            Err(down) => down,
        };
        report(Update::Lost(down));
        if timer.wait(retry) {
            return;
        }
        retry = (retry * 2).min(LAST_RETRY);
    }
}

/// Comprueba cada [`CHECK_EVERY`] que el servicio contesta: una conexión de avisos abierta no dice si el
/// servicio se ha quedado colgado.
pub fn check(service: &impl Service, timer: &impl Timer, report: &mut dyn FnMut(Update)) {
    while !timer.wait(CHECK_EVERY) {
        report(match service.ping() {
            Ok(()) => Update::Healthy,
            Err(down) => Update::Unhealthy(down),
        });
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    use super::*;

    /// El reloj falso: las esperas lo adelantan, y a la de `stop_after` dice que hay que dejarlo.
    struct Clock {
        start: Instant,
        passed: Rc<Cell<Duration>>,
        waits: RefCell<Vec<u64>>,
        stop_after: usize,
    }

    impl Clock {
        fn new(stop_after: usize) -> Self {
            Self {
                start: Instant::now(),
                passed: Rc::default(),
                waits: RefCell::default(),
                stop_after,
            }
        }
    }

    impl Timer for Clock {
        fn now(&self) -> Instant {
            self.start + self.passed.get()
        }

        fn wait(&self, limit: Duration) -> bool {
            self.waits.borrow_mut().push(limit.as_secs());
            self.passed.set(self.passed.get() + limit);
            self.waits.borrow().len() >= self.stop_after
        }
    }

    /// Lo que hace cada intento de suscribirse: fallar, o dar estos avisos y cortarse al cabo de `lasts`.
    enum Attempt {
        Fails(Down),
        Lasts { lasts: u64, blocks: Vec<u64> },
    }

    struct Fake {
        attempts: RefCell<VecDeque<Attempt>>,
        pings: RefCell<VecDeque<Result<(), Down>>>,
        passed: Rc<Cell<Duration>>,
    }

    impl Fake {
        fn new(clock: &Clock, attempts: Vec<Attempt>) -> Self {
            Self {
                attempts: RefCell::new(attempts.into()),
                pings: RefCell::default(),
                passed: Rc::clone(&clock.passed),
            }
        }
    }

    struct Fed {
        blocks: VecDeque<u64>,
        lasts: Duration,
        passed: Rc<Cell<Duration>>,
    }

    impl Notices for Fed {
        fn next(&mut self) -> Result<Notice, Down> {
            match self.blocks.pop_front() {
                Some(more) => Ok(Notice::Many {
                    blocks: Vec::new(),
                    more,
                }),
                None => {
                    self.passed.set(self.passed.get() + self.lasts);
                    Err(Down::Stopped)
                }
            }
        }
    }

    impl Service for Fake {
        type Notices = Fed;

        fn subscribe(&self) -> Result<Fed, Down> {
            match self.attempts.borrow_mut().pop_front() {
                Some(Attempt::Fails(down)) => Err(down),
                Some(Attempt::Lasts { lasts, blocks }) => Ok(Fed {
                    blocks: blocks.into(),
                    lasts: Duration::from_secs(lasts),
                    passed: Rc::clone(&self.passed),
                }),
                None => Err(Down::Stopped),
            }
        }

        fn ping(&self) -> Result<(), Down> {
            self.pings.borrow_mut().pop_front().unwrap_or(Ok(()))
        }
    }

    fn followed(clock: &Clock, attempts: Vec<Attempt>) -> Vec<Update> {
        let service = Fake::new(clock, attempts);
        let mut updates = Vec::new();
        follow(
            &service,
            clock,
            &mut |update| updates.push(update),
            &mut |_| {},
        );
        updates
    }

    #[test]
    fn cada_aviso_llega_a_quien_lo_ensena() {
        let clock = Clock::new(1);
        let service = Fake::new(
            &clock,
            vec![Attempt::Lasts {
                lasts: 60,
                blocks: vec![2, 0, 5],
            }],
        );
        let mut notified = Vec::new();
        follow(&service, &clock, &mut |_| {}, &mut |notice| {
            notified.push(notice.clone());
        });
        let many = |more| Notice::Many {
            blocks: Vec::new(),
            more,
        };
        // También los que no suman bloqueos: ponen al día un aviso.
        assert_eq!(notified, [many(2), many(0), many(5)]);
    }

    #[test]
    fn las_esperas_crecen_hasta_un_tope() {
        let clock = Clock::new(7);
        let updates = followed(&clock, Vec::new());
        assert_eq!(*clock.waits.borrow(), [1, 2, 4, 8, 16, 30, 30]);
        assert_eq!(updates, vec![Update::Lost(Down::Stopped); 7]);
    }

    #[test]
    fn cuenta_lo_que_pasa_y_sus_bloqueos() {
        let clock = Clock::new(2);
        let attempts = vec![
            Attempt::Fails(Down::Unresponsive),
            Attempt::Lasts {
                lasts: 60,
                blocks: vec![1, 0, 3],
            },
        ];
        let updates = followed(&clock, attempts);
        assert_eq!(
            updates,
            [
                Update::Lost(Down::Unresponsive),
                Update::Subscribed,
                Update::Blocks(1),
                Update::Blocks(3),
                Update::Lost(Down::Stopped),
            ]
        );
    }

    #[test]
    fn tras_una_conexion_que_dura_se_vuelve_a_insistir_pronto() {
        let clock = Clock::new(5);
        let attempts = vec![
            Attempt::Fails(Down::Stopped),
            Attempt::Fails(Down::Stopped),
            Attempt::Fails(Down::Stopped),
            Attempt::Lasts {
                lasts: 600,
                blocks: vec![],
            },
        ];
        followed(&clock, attempts);
        assert_eq!(*clock.waits.borrow(), [1, 2, 4, 1, 2]);
    }

    #[test]
    fn una_que_se_cae_al_abrirse_no_reinicia_las_esperas() {
        let clock = Clock::new(4);
        let short = || Attempt::Lasts {
            lasts: 1,
            blocks: vec![],
        };
        followed(&clock, vec![short(), short(), short(), short()]);
        assert_eq!(*clock.waits.borrow(), [1, 2, 4, 8]);
    }

    #[test]
    fn comprueba_cada_medio_minuto_que_contesta() {
        let clock = Clock::new(4);
        let service = Fake::new(&clock, Vec::new());
        service
            .pings
            .borrow_mut()
            .extend([Ok(()), Err(Down::Unresponsive), Ok(())]);
        let mut updates = Vec::new();
        check(&service, &clock, &mut |update| updates.push(update));
        assert_eq!(*clock.waits.borrow(), [30, 30, 30, 30]);
        assert_eq!(
            updates,
            [
                Update::Healthy,
                Update::Unhealthy(Down::Unresponsive),
                Update::Healthy,
            ]
        );
    }
}
