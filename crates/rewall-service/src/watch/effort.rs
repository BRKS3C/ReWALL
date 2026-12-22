//! Lo que trabaja el servicio, con un tope (R35): provocar descartes no le cuesta nada a quien los provoca.

use std::time::{Duration, Instant};

/// Por cada segundo de trabajo, los que pasan hasta el siguiente: un 10 % de un núcleo como mucho.
const REST: u32 = 10;

/// El trabajo que se puede hacer seguido después de estar un rato en reposo: lo normal no espera.
const SAVED: Duration = Duration::from_secs(2);

/// El tiempo de leer WFP y explicar descartes.
#[derive(Debug)]
pub(super) struct Effort {
    /// Hasta entonces no se puede trabajar más.
    ready: Instant,
}

impl Effort {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            ready: earliest(now),
        }
    }

    /// Lo que falta para poder trabajar.
    pub(super) fn rest(&self, now: Instant) -> Duration {
        self.ready.saturating_duration_since(now)
    }

    /// Se ha trabajado desde `from` hasta `to`.
    pub(super) fn worked(&mut self, from: Instant, to: Instant) {
        let spent = to.saturating_duration_since(from);
        self.ready = self.ready.max(earliest(from)) + spent * REST;
    }
}

/// Lo ahorrado tiene tope.
fn earliest(now: Instant) -> Instant {
    // Recién encendido el PC, el reloj no llega tan atrás.
    now.checked_sub(SAVED * REST).unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn despues_de_lo_ahorrado_hay_que_descansar() {
        let start = Instant::now() + SAVED * REST;
        let mut effort = Effort::new(start);
        assert!(effort.rest(start).is_zero());
        let second = Duration::from_secs(1);
        effort.worked(start, start + second);
        assert!(effort.rest(start + second).is_zero());
        effort.worked(start + second, start + 3 * second);
        assert_eq!(effort.rest(start + 3 * second), 7 * second);
        // Un trabajo largo se paga entero, y por mucho que se espere no se ahorra más.
        let later = start + 1000 * second;
        effort.worked(later, later + 5 * second);
        assert_eq!(effort.rest(later + 5 * second), 25 * second);
    }
}
