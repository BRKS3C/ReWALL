//! Las notas del diagnóstico ([`Note`]).

use rewall_model::{Lang, tr};

use super::weight;
use crate::appid::windows_fold;
use crate::diagnosis::Note;

pub(crate) fn note(lang: Lang, note: &Note) -> String {
    match note {
        Note::NotADrop { event_type } => tr!(
            lang,
            "El evento no es un descarte (tipo {event_type}): no hay nada que explicar.",
            "The event is not a drop (type {event_type}): there is nothing to explain."
        ),
        Note::LayerMissing { layer_id } => tr!(
            lang,
            "La capa {layer_id} del evento no está en la foto de WFP.",
            "The event's layer {layer_id} is not in the WFP snapshot."
        ),
        Note::DiscardLayer { layer } => tr!(
            lang,
            "La capa {layer} es de descartes: solo ve lo que ya se descartó.",
            "The layer {layer} is a discard layer: it only sees what was already dropped."
        ),
        Note::FilterGone { filter_id } => tr!(
            lang,
            "El filtro {filter_id} ya no existe: era de una sesión dinámica que ya se cerró o se \
             borró después del descarte.",
            "The filter {filter_id} no longer exists: it belonged to a dynamic session that has \
             since closed, or it was deleted after the drop."
        ),
        Note::OtherLayer {
            filter_id,
            filter_layer,
            event_layer,
        } => tr!(
            lang,
            "El filtro {filter_id} está en otra capa ({filter_layer}) que la del evento \
             ({event_layer}).",
            "The filter {filter_id} is in a different layer ({filter_layer}) from the event's \
             ({event_layer})."
        ),
        Note::ProgramNotGiven => lang
            .pick(
                "No se dijo qué programa es: las reglas de un programa concreto quedan en \
                 «depende».",
                "No program was given: the rules for a specific program are left as “depends”.",
            )
            .to_owned(),
        Note::SameWeightFilters => lang
            .pick(
                "Hay filtros del mismo peso que el que decide, y Windows no documenta en qué \
                 orden los consulta: ReWALL da por bueno el filtro normal (fue lo que pasó en el \
                 caso real de amwall) y cita el otro como excepción.",
                "Some filters weigh the same as the deciding one, and Windows does not document \
                 the order in which it checks them: ReWALL goes with the regular filter (that is \
                 what happened in the real amwall case) and lists the other one as an exception.",
            )
            .to_owned(),
        Note::SubLayerMissing { key } => tr!(
            lang,
            "La subcapa {key} del filtro no está en la foto de WFP.",
            "The filter's sublayer {key} is not in the WFP snapshot."
        ),
        Note::ProviderMissing { key } => tr!(
            lang,
            "El proveedor {key} del filtro no está en la foto de WFP.",
            "The filter's provider {key} is not in the WFP snapshot."
        ),
        Note::NotABlock { action } => tr!(
            lang,
            "La acción del filtro ({action}) no es un bloqueo: el descarte lo decidió otra cosa.",
            "The filter's action ({action}) is not a block: something else decided the drop."
        ),
        Note::Capability => lang
            .pick(
                "La app no declara en su manifiesto que necesite la red (capacidades de las apps \
                 de la Store): Windows la bloquea y ReWALL no puede cambiarlo.",
                "The app does not declare in its manifest that it needs the network (Store app \
                 capabilities): Windows blocks it and ReWALL cannot change that.",
            )
            .to_owned(),
        Note::Callout => lang
            .pick(
                "Lo decide un driver (callout), que puede vetar incluso un permiso duro: ReWALL \
                 solo puede explicarlo.",
                "A driver (callout) decides it, and it can veto even a hard permit: ReWALL can \
                 only explain it.",
            )
            .to_owned(),
        Note::HardPermitOverrides { owner } => {
            let owner = owner.text(lang);
            tr!(
                lang,
                "Un permiso duro de ReWALL anularía este bloqueo de {owner}: si es el kill switch \
                 de una VPN, el programa saldría por fuera de ella.",
                "A hard permit from ReWALL would override this block from {owner}: if it is the \
                 kill switch of a VPN, the program's traffic would go outside the VPN."
            )
        }
        Note::TieWithRewall { weight: tied } => {
            let tied = weight(*tied);
            tr!(
                lang,
                "La subcapa que bloquea pesa lo mismo que la de ReWALL ({tied}): con un empate, \
                 Windows no garantiza cuál de las dos decide antes.",
                "The blocking sublayer weighs the same as ReWALL's ({tied}): with a tie, Windows \
                 does not guarantee which of the two decides first."
            )
        }
        Note::OwnerUnknown { owner } => {
            let owner = owner.text(lang);
            tr!(
                lang,
                "No se sabe si {owner} sigue instalado.",
                "It is not known whether {owner} is still installed."
            )
        }
        Note::PersistentOrphan => lang
            .pick(
                "El filtro es persistente: Windows lo guarda y lo vuelve a aplicar en cada \
                 arranque, aunque se desinstale el programa que lo creó.",
                "The filter is persistent: Windows stores it and applies it again at every boot, \
                 even if the program that created it is uninstalled.",
            )
            .to_owned(),
        Note::CannotCompare => lang
            .pick(
                "No se puede saber si una regla de ReWALL podría ganarle: falta la subcapa del \
                 filtro.",
                "There is no way to know whether a ReWALL rule could override it: the filter's \
                 sublayer is missing.",
            )
            .to_owned(),
        Note::PermitLetterCase {
            filter_id,
            filter_name,
            owner,
            letter,
            more,
        } => {
            let owner = owner.text(lang);
            let written = windows_fold(*letter);
            let more = match more {
                0 => String::new(),
                1 => lang
                    .pick(
                        " Hay otra regla en el mismo caso.",
                        " There is another rule in the same situation.",
                    )
                    .to_owned(),
                n => tr!(
                    lang,
                    " Hay otras {n} reglas en el mismo caso.",
                    " There are {n} other rules in the same situation."
                ),
            };
            tr!(
                lang,
                "Hay una regla que permite este programa, «{filter_name}» (filtro {filter_id}, \
                 dueño: {owner}), pero Windows no la aplica: compara la ruta letra a letra, y la \
                 regla lleva en mayúscula una letra que Windows escribe en minúscula («{letter}» \
                 en vez de «{written}»).{more}",
                "There is a rule that allows this program, “{filter_name}” (filter {filter_id}, \
                 owner: {owner}), but Windows does not apply it: it compares the path letter by \
                 letter, and the rule has an uppercase letter that Windows writes in lowercase \
                 (“{letter}” instead of “{written}”).{more}"
            )
        }
    }
}
