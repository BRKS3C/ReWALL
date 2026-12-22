//! Los bloqueos que esperan a que se expliquen, por turnos: primero el primero de cada programa, después el
//! segundo… Si no caben, sale el que más tenía que esperar. Así, un programa que descarta sin parar hacia
//! destinos distintos no retrasa a los demás ni los echa.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher as _, RandomState};

use rewall_diag::DropGroup;

/// Los que esperan a la vez, y lo que ocupan.
const MAX_WAITING: usize = 512;
const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub(super) struct Waiting {
    /// Por orden: cuántos de su programa tiene delante, y su número.
    turns: BTreeMap<(usize, u64), Turn>,
    /// Cuántos esperan de cada programa.
    programs: HashMap<u64, usize>,
    bytes: usize,
    /// Los programas se distinguen por un resumen de su ruta, que puede ser larguísima.
    hasher: RandomState,
}

struct Turn {
    program: u64,
    group: DropGroup,
}

impl Waiting {
    pub(super) fn len(&self) -> usize {
        self.turns.len()
    }

    /// Añade uno, y devuelve los números de los que salen para hacerle sitio. Puede ser él mismo.
    pub(super) fn push(&mut self, number: u64, group: DropGroup) -> Vec<u64> {
        let program = self.hasher.hash_one(&group.key.app_id);
        let ahead = self.programs.entry(program).or_default();
        let turn = (*ahead, number);
        *ahead += 1;
        self.bytes = self.bytes.saturating_add(group.bytes());
        self.turns.insert(turn, Turn { program, group });
        let mut out = Vec::new();
        while self.turns.len() > MAX_WAITING || self.bytes > MAX_BYTES {
            let Some(((_, number), turn)) = self.turns.pop_last() else {
                break;
            };
            self.removed(&turn);
            out.push(number);
        }
        out
    }

    /// El siguiente, que sigue esperando.
    pub(super) fn peek(&self) -> Option<&DropGroup> {
        self.turns.first_key_value().map(|(_, turn)| &turn.group)
    }

    /// El siguiente, con su número.
    pub(super) fn pop(&mut self) -> Option<(u64, DropGroup)> {
        let ((_, number), turn) = self.turns.pop_first()?;
        self.removed(&turn);
        Some((number, turn.group))
    }

    fn removed(&mut self, turn: &Turn) {
        self.bytes = self.bytes.saturating_sub(turn.group.bytes());
        if let Some(count) = self.programs.get_mut(&turn.program) {
            *count -= 1;
            if *count == 0 {
                self.programs.remove(&turn.program);
            }
        }
    }

    /// Los filtros de los que esperan.
    pub(super) fn filters(&self) -> impl Iterator<Item = u64> {
        self.turns
            .values()
            .filter_map(|turn| turn.group.latest.filter_id())
    }
}

#[cfg(test)]
mod tests {
    use rewall_diag::{DropGroups, EventClass};
    use rewall_model::{NetEvent, NetEventKind, UtcTime};

    use super::*;

    fn group(app: &str) -> DropGroup {
        let event = NetEvent {
            time: UtcTime(0),
            kind: NetEventKind::Other(0),
            ip_protocol: None,
            local_addr: None,
            remote_addr: None,
            local_port: None,
            remote_port: None,
            app_id: Some(app.to_owned()),
            user_sid: None,
            package_sid: None,
        };
        let mut groups = DropGroups::new();
        groups.add_classified(event, EventClass::Relevant, false);
        groups.groups()[0].clone()
    }

    #[test]
    fn por_turnos_entre_programas() {
        let mut waiting = Waiting::default();
        for (number, app) in ["a", "a", "a", "b", "c", "b"].into_iter().enumerate() {
            assert!(waiting.push(number as u64, group(app)).is_empty());
        }
        let order: Vec<u64> = std::iter::from_fn(|| waiting.pop())
            .map(|(n, _)| n)
            .collect();
        assert_eq!(order, [0, 3, 4, 1, 5, 2]);
        assert_eq!((waiting.bytes, waiting.programs.len()), (0, 0));
    }

    #[test]
    fn si_no_caben_salen_los_del_que_mas_tiene() {
        let long = "x".repeat(32 * 1024);
        for app in ["a", long.as_str()] {
            let mut waiting = Waiting::default();
            waiting.push(0, group("b"));
            let mut out = Vec::new();
            for number in 1..10_000 {
                out.extend(waiting.push(number, group(app)));
                assert!(waiting.len() <= MAX_WAITING && waiting.bytes <= MAX_BYTES);
            }
            out.extend(waiting.push(10_000, group("c")));
            assert_eq!(out.len() + waiting.len(), 10_001);
            assert!(!out.contains(&0) && !out.contains(&10_000));
        }
    }
}
