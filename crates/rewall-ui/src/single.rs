//! Que solo haya una ventana, también si se pide mientras otra está arrancando o cerrándose.

/// Lo que se insiste antes de darse por vencido: con esperas de 50 ms, dos segundos.
const TRIES: usize = 40;

/// Qué hace este proceso.
#[derive(Debug, PartialEq, Eq)]
pub enum Claim<T> {
    /// Abre la ventana. Sin la instancia única si la que la tiene no contesta.
    Open(Option<T>),
    /// Ya hay una, y se le ha pedido lo que se quería ver.
    Asked,
}

/// `acquire` coge la instancia única y `ask` se lo pide a la ventana que ya hay.
pub fn claim<T>(
    mut acquire: impl FnMut() -> Option<T>,
    mut ask: impl FnMut() -> bool,
    mut wait: impl FnMut(),
) -> Claim<T> {
    for _ in 0..TRIES {
        if let Some(instance) = acquire() {
            return Claim::Open(Some(instance));
        }
        if ask() {
            return Claim::Asked;
        }
        wait();
    }
    Claim::Open(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `free` y `answers`: en qué intento (desde 0) se puede coger y en cuál contesta la otra.
    fn run(free: Option<usize>, answers: Option<usize>) -> (Claim<()>, usize) {
        let (mut taken, mut asked, mut waits) = (0, 0, 0);
        let claim = claim(
            || {
                taken += 1;
                free.filter(|&at| taken > at).map(|_| ())
            },
            || {
                asked += 1;
                answers.is_some_and(|at| asked > at)
            },
            || waits += 1,
        );
        (claim, waits)
    }

    #[test]
    fn sin_otra_se_abre_enseguida() {
        assert_eq!(run(Some(0), None), (Claim::Open(Some(())), 0));
    }

    #[test]
    fn con_otra_abierta_se_le_pide() {
        assert_eq!(run(None, Some(0)), (Claim::Asked, 0));
    }

    /// Dos clics seguidos: la primera aún no puede recibir nada.
    #[test]
    fn si_la_otra_esta_arrancando_se_la_espera() {
        assert_eq!(run(None, Some(3)), (Claim::Asked, 3));
    }

    /// Se pide justo al cerrarla: ya no contesta y aún no ha soltado la instancia.
    #[test]
    fn si_la_otra_se_esta_cerrando_se_abre_cuando_la_suelta() {
        assert_eq!(run(Some(2), None), (Claim::Open(Some(())), 2));
    }

    #[test]
    fn si_no_contesta_nunca_se_abre_igual() {
        assert_eq!(run(None, None), (Claim::Open(None), TRIES));
    }
}
