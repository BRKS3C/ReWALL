//! Lo que sabe la bandeja. La regla: **nunca parece que todo va bien** si el servicio no contesta.

use rewall_ipc::Notice;

/// Por qué no hay servicio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Down {
    /// No está en marcha, o se ha cortado la conexión.
    Stopped,
    /// Está, o alguien con su nombre, y no contesta como debe.
    Unresponsive,
    /// Habla otra versión del protocolo: falta reiniciar la interfaz o el servicio tras actualizar.
    OtherVersion,
}

/// Lo que cambia lo que se sabe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Update {
    /// El servicio ha aceptado la conexión de los avisos.
    Subscribed,
    /// Han llegado avisos de tantos bloqueos.
    Blocks(u64),
    /// Se ha perdido la conexión de los avisos, o no se ha podido abrir.
    Lost(Down),
    /// El servicio ha contestado a la comprobación.
    Healthy,
    /// No ha contestado.
    Unhealthy(Down),
    /// El usuario ya ha visto tantos bloqueos.
    Seen(u64),
}

/// Cómo está todo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Todavía no se sabe.
    Connecting,
    Working {
        new_blocks: u64,
    },
    Down(Down),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Link {
    #[default]
    Connecting,
    Connected,
    Lost(Down),
}

#[derive(Debug, Default)]
pub struct State {
    link: Link,
    /// Lo que dijo la última comprobación, mientras hay conexión.
    silent: Option<Down>,
    new_blocks: u64,
}

impl State {
    /// `true` si cambia lo que se ve.
    pub fn apply(&mut self, update: Update) -> bool {
        let before = self.status();
        match update {
            Update::Subscribed => {
                self.link = Link::Connected;
                self.silent = None;
            }
            Update::Blocks(more) => self.new_blocks = self.new_blocks.saturating_add(more),
            Update::Lost(down) => self.link = Link::Lost(down),
            Update::Healthy => self.silent = None,
            Update::Unhealthy(down) => self.silent = Some(down),
            Update::Seen(seen) => self.new_blocks = self.new_blocks.saturating_sub(seen),
        }
        before != self.status()
    }

    pub fn status(&self) -> Status {
        match self.link {
            Link::Connecting => Status::Connecting,
            Link::Lost(down) => Status::Down(down),
            Link::Connected => match self.silent {
                Some(down) => Status::Down(down),
                None => Status::Working {
                    new_blocks: self.new_blocks,
                },
            },
        }
    }
}

/// Los bloqueos nuevos que trae un aviso. Poner al día uno que ya se contó no suma.
pub fn blocks_in(notice: &Notice) -> u64 {
    match notice {
        Notice::Block(_) => 1,
        Notice::Update(_) => 0,
        Notice::Many { blocks, more } => u64::try_from(blocks.len())
            .unwrap_or(u64::MAX)
            .saturating_add(*more),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(updates: &[Update]) -> Status {
        let mut state = State::default();
        for update in updates {
            state.apply(*update);
        }
        state.status()
    }

    const WORKING: Status = Status::Working { new_blocks: 0 };

    #[test]
    fn al_empezar_no_se_sabe_nada() {
        assert_eq!(after(&[]), Status::Connecting);
    }

    #[test]
    fn solo_funciona_con_la_conexion_de_los_avisos() {
        assert_eq!(after(&[Update::Subscribed]), WORKING);
        // Que conteste a la comprobación no basta: sin avisos no se entera de los bloqueos.
        assert_eq!(after(&[Update::Healthy]), Status::Connecting);
        let stopped = Update::Lost(Down::Stopped);
        assert_eq!(
            after(&[stopped, Update::Healthy]),
            Status::Down(Down::Stopped)
        );
    }

    #[test]
    fn si_se_corta_se_dice_y_al_volver_se_recupera() {
        let lost = [Update::Subscribed, Update::Lost(Down::Stopped)];
        assert_eq!(after(&lost), Status::Down(Down::Stopped));
        let back = [lost[0], lost[1], Update::Subscribed];
        assert_eq!(after(&back), WORKING);
    }

    #[test]
    fn un_servicio_que_no_contesta_no_parece_que_vaya_bien() {
        let hung = [Update::Subscribed, Update::Unhealthy(Down::Unresponsive)];
        assert_eq!(after(&hung), Status::Down(Down::Unresponsive));
        assert_eq!(after(&[hung[0], hung[1], Update::Healthy]), WORKING);
        // Volver a conectar también borra la comprobación vieja.
        assert_eq!(after(&[hung[0], hung[1], Update::Subscribed]), WORKING);
    }

    #[test]
    fn los_bloqueos_se_cuentan_hasta_que_se_ven() {
        let mut state = State::default();
        state.apply(Update::Subscribed);
        assert!(state.apply(Update::Blocks(2)));
        assert_eq!(state.status(), Status::Working { new_blocks: 2 });
        // Llega otro con el menú abierto, que enseñaba 2: queda por ver.
        state.apply(Update::Blocks(1));
        state.apply(Update::Seen(2));
        assert_eq!(state.status(), Status::Working { new_blocks: 1 });
        // Un corte no los olvida.
        state.apply(Update::Lost(Down::Stopped));
        state.apply(Update::Subscribed);
        assert_eq!(state.status(), Status::Working { new_blocks: 1 });
    }

    #[test]
    fn apply_dice_si_cambia_lo_que_se_ve() {
        let mut state = State::default();
        assert!(state.apply(Update::Subscribed));
        assert!(!state.apply(Update::Healthy));
        assert!(!state.apply(Update::Blocks(0)));
        assert!(state.apply(Update::Lost(Down::Stopped)));
        assert!(!state.apply(Update::Lost(Down::Stopped)));
        // Sin conexión, los bloqueos no se ven todavía.
        assert!(!state.apply(Update::Blocks(3)));
    }
}
