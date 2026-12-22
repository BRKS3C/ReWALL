//! La recogida de eventos de red de WFP. Sin ella no llegan los descartes, así que el servicio la enciende. Es
//! de todo el PC y sigue así aunque se reinicie: si estaba apagada, se apunta en la clave del servicio y al
//! desinstalar ReWALL se deja como estaba.

use rewall_model::WfpReason;
use rewall_sys::service::{ServiceError, parameter, set_parameter};
use rewall_sys::wfp::Engine;

const WAS_OFF: &str = "EventCollectionWasOff";

/// Apunta que estaba apagada. Se hace **antes** de encenderla: si el servicio se corta entre medias, apagar
/// lo que ya está apagado no cambia nada.
pub(crate) fn note_was_off(service: &str) -> Result<(), ServiceError> {
    set_parameter(service, WAS_OFF, 1)
}

/// La apaga si la encendió ese servicio, que ya está parado y todavía no se ha borrado.
pub(crate) fn restore(service: &str) -> Result<(), WfpReason> {
    // Si no se puede leer la clave, no se sabe que la encendiera ReWALL: no se toca.
    if matches!(parameter(service, WAS_OFF), Ok(Some(1))) {
        Engine::open()?.set_event_collection(false)?;
    }
    Ok(())
}
