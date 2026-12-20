//! [`CachedProbe`]: una [`SystemProbe`] que recuerda las respuestas, para que explicar muchas
//! cosas seguidas (todos los proveedores de `rewall status`, cada descarte de `rewall why
//! --watch`) no repita las consultas caras, como recorrer "Programas instalados" en el registro
//! (revisión de seguridad del prompt 13: un estado o unos eventos que controla otro no deben
//! provocar consultas sin límite).
//!
//! Cada mapa guarda como mucho [`MAX_ENTRIES`] respuestas; las que no caben se preguntan sin
//! guardarlas, así que la memoria tiene tope. Las respuestas no caducan: quien la use durante
//! mucho tiempo la cambia por una nueva cada cierto tiempo.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::Hash;
use std::path::{Path, PathBuf};

use rewall_model::{
    KnownFolder, ProbeError, ProgramIdentity, ServiceState, SystemProbe, UninstallEntry,
};

/// Lo más que guarda cada mapa.
pub const MAX_ENTRIES: usize = 4096;

type Answer<T> = Result<T, ProbeError>;

/// Una sonda que pregunta a otra y recuerda sus respuestas.
pub struct CachedProbe<'a> {
    inner: &'a dyn SystemProbe,
    files: RefCell<HashMap<PathBuf, Answer<bool>>>,
    dos_paths: RefCell<HashMap<String, Answer<Option<PathBuf>>>>,
    services: RefCell<HashMap<String, Answer<ServiceState>>>,
    uninstall: RefCell<Option<Answer<Vec<UninstallEntry>>>>,
    folders: RefCell<HashMap<KnownFolder, Answer<Option<PathBuf>>>>,
    identities: RefCell<HashMap<PathBuf, Answer<Option<ProgramIdentity>>>>,
}

impl<'a> CachedProbe<'a> {
    pub fn new(inner: &'a dyn SystemProbe) -> Self {
        Self {
            inner,
            files: RefCell::default(),
            dos_paths: RefCell::default(),
            services: RefCell::default(),
            uninstall: RefCell::default(),
            folders: RefCell::default(),
            identities: RefCell::default(),
        }
    }
}

/// La respuesta guardada o, si no está, la de `ask`, que se guarda si cabe.
fn remember<K: Eq + Hash, V: Clone>(
    map: &RefCell<HashMap<K, V>>,
    key: K,
    ask: impl FnOnce() -> V,
) -> V {
    if let Some(value) = map.borrow().get(&key) {
        return value.clone();
    }
    let value = ask();
    let mut map = map.borrow_mut();
    if map.len() < MAX_ENTRIES {
        map.insert(key, value.clone());
    }
    value
}

impl SystemProbe for CachedProbe<'_> {
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        remember(&self.files, path.to_path_buf(), || {
            self.inner.file_exists(path)
        })
    }

    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        remember(&self.dos_paths, nt_path.to_owned(), || {
            self.inner.nt_to_dos_path(nt_path)
        })
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        remember(&self.services, name.to_lowercase(), || {
            self.inner.service_state(name)
        })
    }

    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        if let Some(entries) = self.uninstall.borrow().as_ref() {
            return entries.clone();
        }
        let entries = self.inner.uninstall_entries();
        *self.uninstall.borrow_mut() = Some(entries.clone());
        entries
    }

    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        remember(&self.folders, folder, || self.inner.known_folder(folder))
    }

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        remember(&self.identities, path.to_path_buf(), || {
            self.inner.program_identity(path)
        })
    }
}

/// Una sonda que no pregunta nada: todo queda "no se pudo comprobar", con el motivo. Para lo que
/// pasa de un tope (los dueños de `rewall status`): lo que no se comprueba nunca sale "no
/// instalado".
pub(crate) struct Unchecked(pub &'static str);

impl Unchecked {
    fn error(&self, what: &str) -> ProbeError {
        ProbeError {
            what: what.to_owned(),
            reason: self.0.to_owned(),
        }
    }
}

impl SystemProbe for Unchecked {
    fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
        Err(self.error("si existe un archivo"))
    }
    fn nt_to_dos_path(&self, _: &str) -> Result<Option<PathBuf>, ProbeError> {
        Err(self.error("la ruta normal de una ruta NT"))
    }
    fn service_state(&self, _: &str) -> Result<ServiceState, ProbeError> {
        Err(self.error("un servicio"))
    }
    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        Err(self.error("los programas instalados"))
    }
    fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        Err(self.error("una carpeta del sistema"))
    }
    fn program_identity(&self, _: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        Err(self.error("la identidad de un programa"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[derive(Default)]
    struct Counter {
        calls: Cell<usize>,
    }

    impl SystemProbe for Counter {
        fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
            self.calls.set(self.calls.get() + 1);
            Ok(true)
        }
        fn nt_to_dos_path(&self, _: &str) -> Result<Option<PathBuf>, ProbeError> {
            self.calls.set(self.calls.get() + 1);
            Ok(None)
        }
        fn service_state(&self, _: &str) -> Result<ServiceState, ProbeError> {
            self.calls.set(self.calls.get() + 1);
            Ok(ServiceState::Missing)
        }
        fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
            self.calls.set(self.calls.get() + 1);
            Ok(Vec::new())
        }
        fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
            self.calls.set(self.calls.get() + 1);
            Ok(None)
        }
        fn program_identity(&self, _: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
            self.calls.set(self.calls.get() + 1);
            Ok(None)
        }
    }

    #[test]
    fn recuerda_cada_respuesta_y_tiene_tope() {
        let counter = Counter::default();
        let cached = CachedProbe::new(&counter);
        for _ in 0..3 {
            let _ = cached.uninstall_entries();
            let _ = cached.service_state("BFE");
            let _ = cached.service_state("bfe");
            let _ = cached.file_exists(Path::new(r"C:\x.exe"));
            let _ = cached.known_folder(KnownFolder::ProgramFiles);
        }
        assert_eq!(counter.calls.get(), 4);
        // Lo que no cabe se pregunta, pero no se guarda.
        for i in 0..MAX_ENTRIES + 10 {
            let _ = cached.file_exists(Path::new(&format!(r"C:\{i}.exe")));
        }
        assert_eq!(cached.files.borrow().len(), MAX_ENTRIES);
    }

    #[test]
    fn la_sonda_que_no_comprueba_nada_siempre_da_error() {
        let probe = Unchecked("hay demasiados");
        assert!(probe.file_exists(Path::new("C:\\x")).is_err());
        assert!(probe.uninstall_entries().is_err());
        assert_eq!(
            probe.service_state("x").unwrap_err().reason,
            "hay demasiados"
        );
    }
}
