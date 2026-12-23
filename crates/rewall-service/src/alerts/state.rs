//! Lo que se guarda de los avisos, en la carpeta del historial ([`STATE_FILE`]): los programas que cada usuario
//! ha silenciado y los bloqueos de los que aún no se ha avisado. Todo con tope.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use rewall_ipc::Refusal;
use serde::{Deserialize, Serialize};

use super::STATE_FILE;
use crate::history::{Owner, Storage};

/// Los programas silenciados de un usuario, y lo que ocupan sus rutas: de sobra para silenciar a mano.
const MAX_MUTED: usize = 256;
const MAX_MUTED_BYTES: usize = 128 * 1024;
/// Lo que ocupan las de todos los usuarios, para que el archivo no pase de lo que se lee de uno.
const MAX_ALL_MUTED_BYTES: usize = 1024 * 1024;

/// Los bloqueos sin avisar que se recuerdan, y lo que ocupan sus rutas. Lo normal son ninguno o unos pocos:
/// se quedan los silenciados y los que no dio tiempo a avisar.
const MAX_UNALERTED: usize = 1024;
const MAX_UNALERTED_BYTES: usize = 256 * 1024;

#[derive(Default, Serialize, Deserialize)]
pub(super) struct State {
    /// Los programas silenciados de cada usuario (SID), por su clave.
    #[serde(default)]
    muted: BTreeMap<String, BTreeSet<String>>,
    /// Lo que aún no se ha avisado, por su número.
    #[serde(default)]
    unalerted: BTreeMap<u64, Unalerted>,
    /// Si hay algo sin escribir.
    #[serde(skip)]
    pub(super) dirty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Unalerted {
    pub(super) owner: Owner,
    /// La clave del programa.
    pub(super) program: String,
    pub(super) publisher: Option<String>,
    pub(super) protected: bool,
}

fn bytes_of<'a>(programs: impl IntoIterator<Item = &'a String>) -> usize {
    programs.into_iter().map(String::len).sum()
}

impl State {
    /// Lo que haya, o nada si no se puede leer o no tiene buena forma.
    pub(super) fn load(disk: &dyn Storage) -> Self {
        let read = disk.read(STATE_FILE).ok();
        let mut state: Self = read
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        state.trim_unalerted();
        for programs in state.muted.values_mut() {
            while programs.len() > MAX_MUTED || bytes_of(programs.iter()) > MAX_MUTED_BYTES {
                programs.pop_last();
            }
        }
        state
    }

    /// Escribe lo que haya. Si no se puede, queda pendiente.
    pub(super) fn save(&mut self, disk: &dyn Storage) {
        if !self.dirty {
            return;
        }
        let written =
            serde_json::to_vec(self).map(|bytes| disk.replace(STATE_FILE, &bytes).is_ok());
        self.dirty = !written.unwrap_or(false);
    }

    pub(super) fn waiting(&self, id: u64) -> Option<&Unalerted> {
        self.unalerted.get(&id)
    }

    pub(super) fn remember(&mut self, id: u64, block: Unalerted) {
        self.unalerted.insert(id, block);
        self.dirty = true;
        self.trim_unalerted();
    }

    pub(super) fn forget(&mut self, id: u64) {
        self.dirty |= self.unalerted.remove(&id).is_some();
    }

    /// Hasta que quepan, fuera el más antiguo del usuario que más tiene: ninguno borra lo de otro inventando
    /// programas.
    fn trim_unalerted(&mut self) {
        loop {
            let bytes = bytes_of(self.unalerted.values().map(|b| &b.program));
            let too_many = self.unalerted.len() > MAX_UNALERTED;
            if !too_many && bytes <= MAX_UNALERTED_BYTES {
                return;
            }
            let mut used: HashMap<&Owner, usize> = HashMap::new();
            for block in self.unalerted.values() {
                let weight = if too_many { 1 } else { block.program.len() };
                *used.entry(&block.owner).or_default() += weight;
            }
            let most = used.into_iter().max_by_key(|(_, weight)| *weight);
            let oldest = most.and_then(|(owner, _)| {
                let mut theirs = self.unalerted.iter().filter(|(_, b)| b.owner == *owner);
                theirs.next().map(|(id, _)| *id)
            });
            let Some(oldest) = oldest else { return };
            self.unalerted.remove(&oldest);
        }
    }

    pub(super) fn is_muted(&self, user: &str, program: &str) -> bool {
        self.muted
            .get(user)
            .is_some_and(|programs| programs.contains(program))
    }

    pub(super) fn mute(&mut self, user: &str, program: &str) -> Result<(), Refusal> {
        if self.is_muted(user, program) {
            return Ok(());
        }
        let all: usize = self.muted.values().map(|p| bytes_of(p.iter())).sum();
        let mine = self.muted.get(user);
        let full = mine.is_some_and(|p| {
            p.len() >= MAX_MUTED || bytes_of(p.iter()) + program.len() > MAX_MUTED_BYTES
        });
        if full || program.len() > MAX_MUTED_BYTES || all + program.len() > MAX_ALL_MUTED_BYTES {
            return Err(Refusal::TooManyMuted);
        }
        let programs = self.muted.entry(user.to_owned()).or_default();
        programs.insert(program.to_owned());
        self.dirty = true;
        Ok(())
    }

    pub(super) fn unmute(&mut self, user: &str, program: &str) {
        let Some(programs) = self.muted.get_mut(user) else {
            return;
        };
        self.dirty |= programs.remove(program);
        if programs.is_empty() {
            self.muted.remove(user);
        }
    }
}
