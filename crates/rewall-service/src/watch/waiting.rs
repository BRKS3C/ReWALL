//! Los bloqueos que esperan a que se expliquen, por turnos entre usuarios y, en los de cada uno, entre
//! programas: primero el primero de cada programa, después el segundo… Si no caben, sale el que más tenía que
//! esperar del usuario que más ocupa.
//!
//! Así, un programa que descarta sin parar hacia destinos distintos no retrasa a los demás ni los echa, y otra
//! cuenta tampoco, aunque use muchos programas (revisión de seguridad del prompt 25).
//!
//! Entre los programas de un mismo usuario van por orden de llegada, pero, en cada turno, primero los
//! instalados ([`Protected`]): un programa sin administrador no puede poner ninguno ahí, así que no puede
//! dejar sin explicar el de otro inventando miles (prompt 27).

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasher as _, RandomState};

use rewall_diag::DropGroup;

use crate::protected::Protected;

/// Los que esperan a la vez, y lo que ocupan.
const MAX_WAITING: usize = 512;
const MAX_BYTES: usize = 2 * 1024 * 1024;

/// Los usuarios y los programas se distinguen por un resumen: la ruta de un programa puede ser larguísima.
#[derive(Default)]
pub(super) struct Waiting {
    users: HashMap<u64, User>,
    /// Cuántos se han atendido.
    served: u64,
    len: usize,
    bytes: usize,
    hasher: RandomState,
    protected: Protected,
}

/// Los de un usuario. Solo está mientras tenga alguno.
struct User {
    /// Por orden.
    turns: BTreeMap<Order, Turn>,
    /// Cuántos esperan de cada programa.
    programs: HashMap<u64, usize>,
    bytes: usize,
    /// Cuándo se atendió al último, o cuándo llegó el primero.
    last_served: u64,
}

/// Cuántos de su programa tenía delante, si no está instalado, y su número.
type Order = (usize, bool, u64);

struct Turn {
    program: u64,
    group: DropGroup,
}

impl User {
    fn removed(&mut self, turn: &Turn) {
        self.bytes = self.bytes.saturating_sub(turn.group.bytes());
        if let Some(count) = self.programs.get_mut(&turn.program) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.programs.remove(&turn.program);
            }
        }
    }
}

impl Waiting {
    pub(super) fn protecting(protected: Protected) -> Self {
        Self {
            protected,
            ..Self::default()
        }
    }

    pub(super) fn len(&self) -> usize {
        self.len
    }

    /// Añade uno, y devuelve los números de los que salen para hacerle sitio. Puede ser él mismo.
    pub(super) fn push(&mut self, number: u64, group: DropGroup) -> Vec<u64> {
        let program = self.hasher.hash_one(&group.key.app_id);
        let user = self.hasher.hash_one(&group.latest.user_sid);
        let bytes = group.bytes();
        let app = group.key.app_id.as_deref();
        let other = !app.is_some_and(|app| self.protected.contains(app));
        // Quien llega se pone detrás de los que ya esperaban: vaciar la lista y volver no adelanta a nadie.
        let user = self.users.entry(user).or_insert_with(|| User {
            turns: BTreeMap::new(),
            programs: HashMap::new(),
            bytes: 0,
            last_served: self.served,
        });
        let ahead = user.programs.entry(program).or_default();
        let turn = (*ahead, other, number);
        *ahead += 1;
        user.bytes = user.bytes.saturating_add(bytes);
        user.turns.insert(turn, Turn { program, group });
        self.len += 1;
        self.bytes = self.bytes.saturating_add(bytes);
        let mut out = Vec::new();
        while self.len > MAX_WAITING || self.bytes > MAX_BYTES {
            let most = self.users.iter().max_by_key(|(_, user)| user.bytes);
            let Some((number, _)) = most
                .map(|(id, _)| *id)
                .and_then(|id| self.take(id, BTreeMap::pop_last))
            else {
                break;
            };
            out.push(number);
        }
        out
    }

    /// El usuario al que le toca: el que hace más que no se atiende.
    fn next_user(&self) -> Option<u64> {
        let next = self
            .users
            .iter()
            .min_by_key(|(id, user)| (user.last_served, **id));
        next.map(|(id, _)| *id)
    }

    /// El siguiente, que sigue esperando.
    pub(super) fn peek(&self) -> Option<&DropGroup> {
        let user = self.users.get(&self.next_user()?)?;
        user.turns.first_key_value().map(|(_, turn)| &turn.group)
    }

    /// El siguiente, con su número.
    pub(super) fn pop(&mut self) -> Option<(u64, DropGroup)> {
        let id = self.next_user()?;
        self.served = self.served.saturating_add(1);
        if let Some(user) = self.users.get_mut(&id) {
            user.last_served = self.served;
        }
        self.take(id, BTreeMap::pop_first)
    }

    fn take(
        &mut self,
        id: u64,
        which: impl Fn(&mut BTreeMap<Order, Turn>) -> Option<(Order, Turn)>,
    ) -> Option<(u64, DropGroup)> {
        let user = self.users.get_mut(&id)?;
        let ((_, _, number), turn) = which(&mut user.turns)?;
        user.removed(&turn);
        if user.turns.is_empty() {
            self.users.remove(&id);
        }
        self.len = self.len.saturating_sub(1);
        self.bytes = self.bytes.saturating_sub(turn.group.bytes());
        Some((number, turn.group))
    }

    /// Los filtros de los que esperan.
    pub(super) fn filters(&self) -> impl Iterator<Item = u64> {
        let turns = self.users.values().flat_map(|user| user.turns.values());
        turns.filter_map(|turn| turn.group.latest.filter_id())
    }
}

#[cfg(test)]
mod tests {
    use rewall_diag::{DropGroups, EventClass};
    use rewall_model::{NetEvent, NetEventKind, UtcTime};

    use super::*;

    fn group(app: &str) -> DropGroup {
        group_of("yo", app)
    }

    fn group_of(user: &str, app: &str) -> DropGroup {
        let event = NetEvent {
            time: UtcTime(0),
            kind: NetEventKind::Other(0),
            ip_protocol: None,
            local_addr: None,
            remote_addr: None,
            local_port: None,
            remote_port: None,
            app_id: Some(app.to_owned()),
            user_sid: Some(user.to_owned()),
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
        assert_eq!(
            (waiting.bytes, waiting.len(), waiting.users.len()),
            (0, 0, 0)
        );
    }

    #[test]
    fn y_por_turnos_entre_usuarios() {
        let mut waiting = Waiting::default();
        let users = ["yo", "yo", "yo", "otro", "yo", "otro"];
        for (number, user) in users.into_iter().enumerate() {
            waiting.push(number as u64, group_of(user, &format!("{number}")));
        }
        let mut order = Vec::new();
        while let Some(next) = waiting.peek().cloned() {
            let (number, group) = waiting.pop().unwrap();
            assert_eq!(next, group, "el que se enseña es el que sale");
            order.push(users[number as usize]);
        }
        let turns = &order[..4];
        assert!(turns.windows(2).all(|pair| pair[0] != pair[1]), "{order:?}");
        assert_eq!(order.len(), 6);
    }

    /// Quien vuelve a llegar cada vez que le atienden no pasa siempre delante.
    #[test]
    fn irse_y_volver_no_adelanta() {
        let mut waiting = Waiting::default();
        for number in 0..3 {
            waiting.push(number, group_of("yo", &format!("{number}")));
        }
        let mut mine = 0;
        for number in 100..106 {
            waiting.push(number, group_of("otro", &format!("{number}")));
            let (served, _) = waiting.pop().unwrap();
            mine += u32::from(served < 100);
        }
        assert_eq!(mine, 3);
    }

    /// Uno instalado pasa delante de los que no, y no sale por los que se inventen.
    #[test]
    fn lo_instalado_no_se_pierde_entre_inventados() {
        let folder = r"\device\harddiskvolume2\program files\";
        let mut waiting = Waiting::protecting(Protected::new([folder], []));
        let mut out = Vec::new();
        for number in 0..10_000 {
            out.extend(waiting.push(number, group(&format!("{number}"))));
        }
        let real = 10_000;
        out.extend(waiting.push(real, group(&format!("{folder}a.exe"))));
        assert!(!out.contains(&real));
        assert_eq!(waiting.pop().unwrap().0, real);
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
