//! Contador de trabajo para los tests (auditoría de la fase 1, prompt 14c1).
//!
//! Los tests que vigilan que una foto de WFP enorme no dispare el trabajo (W5) lo miden en
//! pasos, no en tiempo de reloj, y cortan con un pánico al pasar del tope que ponen, en vez de
//! colgar la suite si el arreglo falta. Cuentan los recorridos de la foto
//! ([`crate::WfpSnapshot::filters`] y compañía cobran todos sus elementos; los índices, solo
//! los que devuelven) y los pasos que cada crate cobre con [`charge`].
//!
//! Solo cuenta con la feature `work-counter`, que activan las `dev-dependencies` de los crates
//! que lo usan: en el programa, [`charge`] no hace nada y el compilador la quita.

/// Cobra `steps` pasos del tope del test en marcha en este hilo, si hay alguno.
#[inline]
pub fn charge(steps: usize) {
    #[cfg(feature = "work-counter")]
    counter::charge(steps);
    #[cfg(not(feature = "work-counter"))]
    let _ = steps;
}

/// Ejecuta `f` con un tope de `steps` pasos (solo con la feature `work-counter`) y devuelve su
/// resultado y los pasos que gastó. Si `f` gasta más, hay un pánico: el test falla en vez de
/// colgarse.
#[cfg(feature = "work-counter")]
pub fn with_budget<T>(steps: u64, f: impl FnOnce() -> T) -> (T, u64) {
    counter::with_budget(steps, f)
}

#[cfg(feature = "work-counter")]
mod counter {
    use std::cell::Cell;

    thread_local! {
        /// Pasos que quedan del tope del test en marcha (cada test de Rust va en su hilo).
        static LEFT: Cell<Option<u64>> = const { Cell::new(None) };
    }

    pub(super) fn charge(steps: usize) {
        LEFT.with(|left| {
            if let Some(n) = left.get() {
                let steps = u64::try_from(steps).unwrap_or(u64::MAX);
                assert!(
                    steps <= n,
                    "se pasó del tope de trabajo del test: el coste crece sin límite"
                );
                left.set(Some(n - steps));
            }
        });
    }

    pub(super) fn with_budget<T>(steps: u64, f: impl FnOnce() -> T) -> (T, u64) {
        LEFT.with(|left| left.set(Some(steps)));
        let result = f();
        let left = LEFT.with(|left| left.replace(None)).unwrap_or(0);
        (result, steps - left)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn cuenta_los_pasos_y_corta_al_pasar_del_tope() {
            let ((), used) = with_budget(10, || {
                charge(4);
                charge(6);
            });
            assert_eq!(used, 10);
            // Sin tope, no cuenta nada.
            charge(1_000);
            let over = std::panic::catch_unwind(|| with_budget(10, || charge(11)));
            assert!(over.is_err());
        }
    }
}
