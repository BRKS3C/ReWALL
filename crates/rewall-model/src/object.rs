//! Objetos de WFP: proveedores, subcapas, capas y filtros.

use serde::{Deserialize, Serialize};

use crate::flags::{self, Flags};
use crate::{ActionStrength, Condition, FilterAction, Key};

/// Un proveedor (`FWPM_PROVIDER0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provider {
    pub key: Key,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub flags: Flags,
    /// Servicio de Windows que lo registró, si lo dijo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
}

/// Una subcapa (`FWPM_SUBLAYER0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubLayer {
    pub key: Key,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub flags: Flags,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_key: Option<Key>,
    /// Las subcapas se recorren de más a menos peso.
    pub weight: u16,
}

/// Una capa tal como la da el sistema: su clave y su `layerId` numérico, que es lo que trae
/// un evento de descarte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerInfo {
    pub key: Key,
    pub layer_id: u16,
    #[serde(default)]
    pub name: String,
}

/// Peso pedido al crear un filtro (`FWPM_FILTER0.weight`, un `FWP_VALUE0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestedWeight {
    /// `FWP_EMPTY`: lo calcula BFE según las condiciones.
    Auto,
    /// `FWP_UINT8` de 0 a 15: va a los 4 bits altos del peso efectivo.
    Range(u8),
    /// `FWP_UINT64`: se usa tal cual.
    Exact(u64),
    /// Otro tipo, tal como llegó.
    Unknown(String),
}

/// Un filtro (`FWPM_FILTER0`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Filter {
    /// Identificador de ejecución (LUID): es lo que trae un evento de descarte. BFE lo vuelve
    /// a asignar al arrancar, así que solo vale para la foto en la que se leyó.
    pub filter_id: u64,
    pub key: Key,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub flags: Flags,
    /// Proveedor del filtro. Puede faltar aunque su subcapa sí tenga (caso amwall): ver
    /// [`crate::WfpSnapshot::effective_provider`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_key: Option<Key>,
    pub layer_key: Key,
    pub sublayer_key: Key,
    pub weight: RequestedWeight,
    /// Peso que calculó BFE (`effectiveWeight`): los 4 bits altos son el rango.
    pub effective_weight: u64,
    pub action: FilterAction,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

impl Filter {
    /// Fuerza de su acción en el arbitraje (`SKILLS.md`, "Permitir y bloquear, blandos y
    /// duros; vetos"). `None` si la acción no decide (`CONTINUE`, `NONE`…) o es desconocida.
    pub fn action_strength(&self) -> Option<ActionStrength> {
        ActionStrength::of(&self.action.action_type, self.flags.bits)
    }

    /// `true` si tiene `FWPM_FILTER_FLAG_DISABLED`: no participa en el arbitraje.
    pub fn is_disabled(&self) -> bool {
        self.flags.contains(flags::filter::DISABLED)
    }

    /// `true` si es persistente: sobrevive a reinicios y a la desinstalación de quien lo creó.
    pub fn is_persistent(&self) -> bool {
        self.flags.contains(flags::filter::PERSISTENT)
    }

    /// `true` si es de arranque (`BOOTTIME`): solo actúa hasta que arranca BFE.
    pub fn is_boot_time(&self) -> bool {
        self.flags.contains(flags::filter::BOOTTIME)
    }

    /// Rango del peso efectivo: sus 4 bits altos (`FWPM_AUTO_WEIGHT_BITS` = 60).
    pub fn weight_range(&self) -> u8 {
        (self.effective_weight >> 60) as u8
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::flags::filter::{CLEAR_ACTION_RIGHT, PERSISTENT};
    use crate::{ActionType, Guid, wellknown};

    /// Un filtro de prueba en `ALE_AUTH_CONNECT_V4`, sin proveedor.
    pub(crate) fn filter(id: u64, action: ActionType, flags: u32, sublayer: Key) -> Filter {
        Filter {
            filter_id: id,
            key: Key::Guid(Guid::from_u128(u128::from(id))),
            name: format!("filtro {id}"),
            description: String::new(),
            flags: Flags::new(flags),
            provider_key: None,
            layer_key: Key::Guid(wellknown::FWPM_LAYER_ALE_AUTH_CONNECT_V4),
            sublayer_key: sublayer,
            weight: RequestedWeight::Range(8),
            effective_weight: 0x8000_0000_0000_0000,
            action: FilterAction::new(action),
            conditions: Vec::new(),
        }
    }

    fn strength(action: ActionType, flags: u32) -> Option<ActionStrength> {
        filter(1, action, flags, Key::Guid(Guid::default())).action_strength()
    }

    #[test]
    fn strength_permit_soft() {
        assert_eq!(
            strength(ActionType::Permit, 0),
            Some(ActionStrength::SoftPermit)
        );
        assert_eq!(
            strength(ActionType::Permit, PERSISTENT),
            Some(ActionStrength::SoftPermit)
        );
    }

    #[test]
    fn strength_permit_hard() {
        assert_eq!(
            strength(ActionType::Permit, CLEAR_ACTION_RIGHT),
            Some(ActionStrength::HardPermit)
        );
        assert_eq!(
            strength(ActionType::Permit, PERSISTENT | CLEAR_ACTION_RIGHT),
            Some(ActionStrength::HardPermit)
        );
    }

    #[test]
    fn strength_block_always_hard() {
        assert_eq!(
            strength(ActionType::Block, 0),
            Some(ActionStrength::HardBlock)
        );
        // El catch-all de amwall: PERSISTENT|CLEAR_ACTION_RIGHT.
        assert_eq!(
            strength(ActionType::Block, PERSISTENT | CLEAR_ACTION_RIGHT),
            Some(ActionStrength::HardBlock)
        );
    }

    #[test]
    fn strength_callout() {
        for action in [
            ActionType::CalloutTerminating,
            ActionType::CalloutInspection,
            ActionType::CalloutUnknown,
        ] {
            assert_eq!(
                strength(action.clone(), CLEAR_ACTION_RIGHT),
                Some(ActionStrength::Callout)
            );
            assert_eq!(strength(action, 0), Some(ActionStrength::Callout));
        }
        assert_eq!(strength(ActionType::Continue, 0), None);
        assert_eq!(strength(ActionType::Unknown("x".into()), 0), None);
    }

    #[test]
    fn flags_and_weight() {
        let f = filter(
            90255,
            ActionType::Block,
            PERSISTENT | CLEAR_ACTION_RIGHT,
            Key::Guid(Guid::default()),
        );
        assert!(f.is_persistent());
        assert!(!f.is_disabled());
        assert!(!f.is_boot_time());
        assert_eq!(f.weight_range(), 8);
    }
}
