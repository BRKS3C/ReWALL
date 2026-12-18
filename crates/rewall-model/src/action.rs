//! Acción de un filtro (`FWP_ACTION_*`) y su fuerza en el arbitraje.

use serde::{Deserialize, Serialize};

use crate::Key;

/// Valores de `FWP_ACTION_*` y de sus flags (`fwptypes.h`).
pub mod raw {
    pub const FLAG_TERMINATING: u32 = 0x1000;
    pub const FLAG_NON_TERMINATING: u32 = 0x2000;
    pub const FLAG_CALLOUT: u32 = 0x4000;

    pub const BLOCK: u32 = 0x1 | FLAG_TERMINATING;
    pub const PERMIT: u32 = 0x2 | FLAG_TERMINATING;
    pub const CALLOUT_TERMINATING: u32 = 0x3 | FLAG_CALLOUT | FLAG_TERMINATING;
    pub const CALLOUT_INSPECTION: u32 = 0x4 | FLAG_CALLOUT | FLAG_NON_TERMINATING;
    pub const CALLOUT_UNKNOWN: u32 = 0x5 | FLAG_CALLOUT;
    pub const CONTINUE: u32 = 0x6 | FLAG_NON_TERMINATING;
    pub const NONE: u32 = 0x7;
    pub const NONE_NO_MATCH: u32 = 0x8;
}

/// Tipo de acción de un filtro.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionType {
    Block,
    Permit,
    CalloutTerminating,
    CalloutInspection,
    CalloutUnknown,
    Continue,
    None,
    NoneNoMatch,
    /// Un valor que no está en la tabla, tal como llegó (nombre o número).
    Unknown(String),
}

const ACTIONS: &[(ActionType, u32, &str)] = &[
    (ActionType::Block, raw::BLOCK, "FWP_ACTION_BLOCK"),
    (ActionType::Permit, raw::PERMIT, "FWP_ACTION_PERMIT"),
    (
        ActionType::CalloutTerminating,
        raw::CALLOUT_TERMINATING,
        "FWP_ACTION_CALLOUT_TERMINATING",
    ),
    (
        ActionType::CalloutInspection,
        raw::CALLOUT_INSPECTION,
        "FWP_ACTION_CALLOUT_INSPECTION",
    ),
    (
        ActionType::CalloutUnknown,
        raw::CALLOUT_UNKNOWN,
        "FWP_ACTION_CALLOUT_UNKNOWN",
    ),
    (ActionType::Continue, raw::CONTINUE, "FWP_ACTION_CONTINUE"),
    (ActionType::None, raw::NONE, "FWP_ACTION_NONE"),
    (
        ActionType::NoneNoMatch,
        raw::NONE_NO_MATCH,
        "FWP_ACTION_NONE_NO_MATCH",
    ),
];

impl ActionType {
    /// Del valor numérico de la API.
    pub fn from_raw(value: u32) -> Self {
        ACTIONS.iter().find(|(_, v, _)| *v == value).map_or_else(
            || Self::Unknown(format!("0x{value:x}")),
            |(a, _, _)| a.clone(),
        )
    }

    /// Del nombre que escribe `netsh wfp` (`FWP_ACTION_BLOCK`).
    pub fn from_name(name: &str) -> Self {
        let name = name.trim();
        ACTIONS
            .iter()
            .find(|(_, _, n)| *n == name)
            .map_or_else(|| Self::Unknown(name.to_owned()), |(a, _, _)| a.clone())
    }

    /// Valor numérico, si se conoce.
    pub fn raw(&self) -> Option<u32> {
        ACTIONS
            .iter()
            .find(|(a, _, _)| a == self)
            .map(|(_, v, _)| *v)
    }

    /// Nombre de `fwptypes.h` o el valor desconocido tal como llegó.
    pub fn name(&self) -> &str {
        match self {
            Self::Unknown(text) => text,
            known => ACTIONS
                .iter()
                .find(|(a, _, _)| a == known)
                .map_or("", |(_, _, n)| n),
        }
    }

    /// `true` en las acciones que pasan por un callout (un driver de kernel).
    pub fn is_callout(&self) -> bool {
        self.raw().is_some_and(|v| v & raw::FLAG_CALLOUT != 0)
    }
}

/// Acción de un filtro (`FWPM_ACTION0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterAction {
    #[serde(rename = "type")]
    pub action_type: ActionType,
    /// El callout, en las acciones `CALLOUT_*`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callout_key: Option<Key>,
}

impl FilterAction {
    pub fn new(action_type: ActionType) -> Self {
        Self {
            action_type,
            callout_key: None,
        }
    }
}

/// Fuerza de la acción de un filtro al salir de su subcapa (`SKILLS.md`, "Permitir y
/// bloquear, blandos y duros; vetos").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionStrength {
    /// Permit con el derecho de escritura: una subcapa de menos peso puede bloquear.
    SoftPermit,
    /// Permit con `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`: solo lo anula el veto de un callout.
    HardPermit,
    /// Block de un filtro: duro siempre, lleve o no `CLEAR_ACTION_RIGHT`.
    HardBlock,
    /// Lo decide un callout (driver); su permit o block es blando, y puede vetar.
    Callout,
}

impl ActionStrength {
    /// Fuerza según la tabla de "Filter Arbitration" de Microsoft. `None` si la acción no
    /// decide nada (`CONTINUE`, `NONE`…) o es desconocida.
    pub fn of(action: &ActionType, flags: u32) -> Option<Self> {
        let clear_right = flags & crate::flags::filter::CLEAR_ACTION_RIGHT != 0;
        match action {
            ActionType::Permit if clear_right => Some(Self::HardPermit),
            ActionType::Permit => Some(Self::SoftPermit),
            ActionType::Block => Some(Self::HardBlock),
            a if a.is_callout() => Some(Self::Callout),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_and_names() {
        for (action, value, name) in ACTIONS {
            assert_eq!(&ActionType::from_raw(*value), action);
            assert_eq!(&ActionType::from_name(name), action);
            assert_eq!(action.raw(), Some(*value));
            assert_eq!(action.name(), *name);
        }
        assert_eq!(raw::BLOCK, 0x1001);
        assert_eq!(raw::PERMIT, 0x1002);
        assert_eq!(raw::CALLOUT_TERMINATING, 0x5003);
        assert_eq!(raw::CALLOUT_INSPECTION, 0x6004);
        assert_eq!(raw::CALLOUT_UNKNOWN, 0x4005);
        assert_eq!(raw::CONTINUE, 0x2006);
    }

    #[test]
    fn unknown_is_kept() {
        assert_eq!(
            ActionType::from_raw(0x9999),
            ActionType::Unknown("0x9999".into())
        );
        let a = ActionType::from_name("FWP_ACTION_NUEVA");
        assert_eq!(a, ActionType::Unknown("FWP_ACTION_NUEVA".into()));
        assert_eq!(a.name(), "FWP_ACTION_NUEVA");
        assert_eq!(a.raw(), None);
        assert!(!a.is_callout());
    }

    #[test]
    fn callouts() {
        assert!(ActionType::CalloutTerminating.is_callout());
        assert!(ActionType::CalloutInspection.is_callout());
        assert!(ActionType::CalloutUnknown.is_callout());
        assert!(!ActionType::Block.is_callout());
        assert!(!ActionType::Continue.is_callout());
    }
}
