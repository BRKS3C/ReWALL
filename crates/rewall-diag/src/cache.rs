//! [`CachedProbe`]: una [`SystemProbe`] que recuerda las respuestas, para que explicar muchas
//! cosas seguidas (todos los proveedores de `rewall status`, cada descarte de `rewall why
//! --watch`) no repita las consultas caras, como recorrer "Programas instalados" en el registro
//! (revisión de seguridad del prompt 13: un estado o unos eventos que controla otro no deben
//! provocar consultas sin límite).
//!
//! Cada mapa guarda como mucho [`MAX_ENTRIES`] respuestas, y todos juntos como mucho
//! [`MAX_CACHED_BYTES`]; las que no caben se preguntan sin guardarlas y se cuentan
//! ([`CachedProbe::not_stored`]), así que la memoria tiene tope. Las respuestas no caducan:
//! quien vigila durante mucho tiempo usa [`RenewedProbe`], que la cambia por una nueva cada
//! [`CACHE_TTL`].

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rewall_model::probe::{Signature, VersionInfo};
use rewall_model::{
    FileStamp, KnownFolder, ProbeError, ProbeReason, ProbeSubject, ProgramIdentity, ServiceState,
    SignatureReason, SystemProbe, UninstallEntry, UnreadableDrive,
};

/// Lo más que guarda cada mapa.
pub const MAX_ENTRIES: usize = 4096;

/// Lo más que guardan todos los mapas juntos, en bytes: claves y respuestas, con sus textos y
/// rutas (auditoría de la fase 1, F-e51df0231a: el tope de [`MAX_ENTRIES`] no basta si cada
/// clave es una ruta de hasta 32 767 caracteres, el `appId` de un evento, y los mapas llegaban
/// a cientos de MiB).
///
/// Por qué 16 MiB: una respuesta normal, con una ruta de hasta `MAX_PATH` (260 caracteres),
/// ocupa como mucho 1 KiB, así que los tres mapas de rutas llenos (3 × 4096) caben en unos
/// 12 MiB. Un `rewall status` de una copia real de 600-1000 filtros, o el caso amwall, guarda
/// unas decenas de respuestas, y `why --watch` renueva la caché cada minuto.
pub const MAX_CACHED_BYTES: usize = 16 * 1024 * 1024;

/// Lo que valen las respuestas de una [`RenewedProbe`]: un grupo nuevo de descartes cuesta buscar en la
/// foto, no recorrer el registro (revisión de seguridad del prompt 13).
pub const CACHE_TTL: Duration = Duration::from_secs(60);

type Answer<T> = Result<T, ProbeError>;

/// Una identidad guardada, con la huella del archivo del que se leyó.
type Identified = (Option<FileStamp>, Answer<Option<ProgramIdentity>>);

/// Una sonda que pregunta a otra y recuerda sus respuestas.
pub struct CachedProbe<'a> {
    inner: &'a dyn SystemProbe,
    files: RefCell<HashMap<PathBuf, Answer<bool>>>,
    dos_paths: RefCell<HashMap<String, Answer<Option<PathBuf>>>>,
    services: RefCell<HashMap<String, Answer<ServiceState>>>,
    uninstall: RefCell<Option<Answer<Vec<UninstallEntry>>>>,
    folders: RefCell<HashMap<KnownFolder, Answer<Option<PathBuf>>>>,
    identities: RefCell<HashMap<PathBuf, Identified>>,
    /// Bytes que ocupan las respuestas guardadas en los mapas ([`Bytes`]).
    bytes: Cell<usize>,
    /// Respuestas que no se guardaron por no caber.
    not_stored: Cell<u64>,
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
            bytes: Cell::new(0),
            not_stored: Cell::new(0),
        }
    }

    /// Cuántas respuestas no se guardaron porque un mapa estaba lleno o no quedaban bytes: se
    /// preguntaron sin recordarlas, y la próxima vez se volverán a preguntar.
    pub fn not_stored(&self) -> u64 {
        self.not_stored.get()
    }

    /// La respuesta guardada o, si no está, la de `ask`, que se guarda si cabe en el mapa y en
    /// el tope de bytes.
    fn remember<K: Eq + Hash + Bytes, V: Clone + Bytes>(
        &self,
        map: &RefCell<HashMap<K, V>>,
        key: K,
        ask: impl FnOnce() -> V,
    ) -> V {
        if let Some(value) = map.borrow().get(&key) {
            return value.clone();
        }
        let value = ask();
        self.store(map, key, value.clone());
        value
    }

    /// Guarda una respuesta, o cambia la que había, si cabe en el mapa y en el tope de bytes.
    fn store<K: Eq + Hash + Bytes, V: Bytes>(
        &self,
        map: &RefCell<HashMap<K, V>>,
        key: K,
        value: V,
    ) {
        let mut map = map.borrow_mut();
        let old = map.get(&key).map(|old| entry_bytes(&key, old));
        let total = self
            .bytes
            .get()
            .saturating_sub(old.unwrap_or(0))
            .saturating_add(entry_bytes(&key, &value));
        if (old.is_some() || map.len() < MAX_ENTRIES) && total <= MAX_CACHED_BYTES {
            map.insert(key, value);
            self.bytes.set(total);
        } else {
            self.not_stored.set(self.not_stored.get().saturating_add(1));
        }
    }
}

/// Una [`CachedProbe`] que olvida lo que sabe cada [`CACHE_TTL`]. Para vigilar durante mucho tiempo.
pub struct RenewedProbe<'a> {
    cache: CachedProbe<'a>,
    since: Instant,
    /// Lo que no cupo en las cachés anteriores (auditoría de la fase 1, F-e51df0231a).
    not_stored: u64,
}

impl<'a> RenewedProbe<'a> {
    pub fn new(inner: &'a dyn SystemProbe, now: Instant) -> Self {
        Self {
            cache: CachedProbe::new(inner),
            since: now,
            not_stored: 0,
        }
    }

    /// La sonda, con respuestas que no tienen más de [`CACHE_TTL`]. Llamarla cuando no hay nada que
    /// preguntar suelta la memoria de las viejas.
    pub fn at(&mut self, now: Instant) -> &CachedProbe<'a> {
        if now.saturating_duration_since(self.since) >= CACHE_TTL {
            self.not_stored = self.not_stored();
            self.cache = CachedProbe::new(self.cache.inner);
            self.since = now;
        }
        &self.cache
    }

    /// Cuántas respuestas no se han guardado desde el principio ([`CachedProbe::not_stored`]).
    pub fn not_stored(&self) -> u64 {
        self.not_stored.saturating_add(self.cache.not_stored())
    }
}

/// Lo que ocupa en memoria una respuesta guardada: la clave y el valor, con sus textos y rutas
/// (sin el sobrecoste del mapa ni las reservas de más, que no dependen de lo que llega de
/// fuera).
fn entry_bytes<K: Bytes, V: Bytes>(key: &K, value: &V) -> usize {
    std::mem::size_of::<K>()
        .saturating_add(std::mem::size_of::<V>())
        .saturating_add(key.heap_bytes())
        .saturating_add(value.heap_bytes())
}

/// Los bytes de los textos y las rutas de una clave o de una respuesta.
trait Bytes {
    fn heap_bytes(&self) -> usize;
}

impl Bytes for String {
    fn heap_bytes(&self) -> usize {
        self.len()
    }
}

impl Bytes for PathBuf {
    fn heap_bytes(&self) -> usize {
        self.as_os_str().len()
    }
}

impl Bytes for bool {
    fn heap_bytes(&self) -> usize {
        0
    }
}

impl Bytes for KnownFolder {
    fn heap_bytes(&self) -> usize {
        0
    }
}

impl Bytes for ServiceState {
    fn heap_bytes(&self) -> usize {
        0
    }
}

impl<T: Bytes> Bytes for Option<T> {
    fn heap_bytes(&self) -> usize {
        self.as_ref().map_or(0, Bytes::heap_bytes)
    }
}

impl Bytes for Identified {
    fn heap_bytes(&self) -> usize {
        self.1.heap_bytes()
    }
}

impl<T: Bytes> Bytes for Answer<T> {
    fn heap_bytes(&self) -> usize {
        match self {
            Ok(value) => value.heap_bytes(),
            Err(e) => e.heap_bytes(),
        }
    }
}

impl Bytes for ProbeError {
    fn heap_bytes(&self) -> usize {
        let what = match &self.what {
            ProbeSubject::Service { name: text }
            | ProbeSubject::Exists { path: text }
            | ProbeSubject::NtPath { path: text }
            | ProbeSubject::DosPath { path: text }
            | ProbeSubject::Identity { path: text }
            | ProbeSubject::Contents { path: text } => text.len(),
            ProbeSubject::DriveLetters
            | ProbeSubject::InstalledPrograms
            | ProbeSubject::Folder { .. }
            | ProbeSubject::AnyExists
            | ProbeSubject::AnyDosPath
            | ProbeSubject::AnyService
            | ProbeSubject::AnyFolder
            | ProbeSubject::AnyIdentity => 0,
        };
        // Uno a uno: si un motivo nuevo lleva texto, tiene que contarse.
        let reason = match &self.reason {
            ProbeReason::Windows(error) | ProbeReason::Registry { error, .. } => {
                error.message.len()
            }
            ProbeReason::UnreadableDrives { drives } => drives
                .iter()
                .map(|d| {
                    size_of::<UnreadableDrive>()
                        .saturating_add(d.drive.len())
                        .saturating_add(d.error.message.len())
                })
                .fold(0, usize::saturating_add),
            ProbeReason::TooManyOwners
            | ProbeReason::TimeLimit
            | ProbeReason::NotLocalPath
            | ProbeReason::NetworkDrive
            | ProbeReason::NoSuchDrive
            | ProbeReason::UnknownDriveType { .. }
            | ProbeReason::NulInPath
            | ProbeReason::PathTooLong
            | ProbeReason::NtPathTooLong
            | ProbeReason::BadPathElement
            | ProbeReason::NotFound
            | ProbeReason::Link
            | ProbeReason::Offline
            | ProbeReason::ReparsePoint { .. }
            | ProbeReason::Oplock
            | ProbeReason::Changed
            | ProbeReason::InUse
            | ProbeReason::CaseSensitive
            | ProbeReason::FolderNotProgram
            | ProbeReason::FolderNotFile
            | ProbeReason::TooLarge { .. }
            | ProbeReason::ReadOverflow
            | ProbeReason::NoNtPath
            | ProbeReason::DriveListTooLong { .. }
            | ProbeReason::BadServiceName
            | ProbeReason::ServiceConfigSizeMissing
            | ProbeReason::ServiceConfigSizeUnexpected { .. } => 0,
        };
        what.saturating_add(reason)
    }
}

impl Bytes for SignatureReason {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Windows(error) | Self::RootStore { error } => error.message.len(),
            Self::UserRoot | Self::NoChain | Self::TooLarge { .. } | Self::NotExecutable => 0,
        }
    }
}

impl Bytes for VersionInfo {
    fn heap_bytes(&self) -> usize {
        [
            &self.description,
            &self.product,
            &self.company,
            &self.version,
        ]
        .into_iter()
        .map(Bytes::heap_bytes)
        .fold(0, usize::saturating_add)
    }
}

impl Bytes for Signature {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Valid { signer, .. } => signer.heap_bytes(),
            Self::Invalid { signer, reason, .. } => {
                signer.heap_bytes().saturating_add(reason.heap_bytes())
            }
            Self::Unsigned { .. } => 0,
            Self::Unknown { reason } => reason.heap_bytes(),
        }
    }
}

impl Bytes for ProgramIdentity {
    fn heap_bytes(&self) -> usize {
        self.version
            .heap_bytes()
            .saturating_add(self.signature.heap_bytes())
    }
}

impl SystemProbe for CachedProbe<'_> {
    /// Siempre se pregunta: es lo que dice si lo guardado sigue valiendo.
    fn file_stamp(&self, path: &Path) -> Result<Option<FileStamp>, ProbeError> {
        self.inner.file_stamp(path)
    }
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
        self.remember(&self.files, path.to_path_buf(), || {
            self.inner.file_exists(path)
        })
    }

    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
        self.remember(&self.dos_paths, nt_path.to_owned(), || {
            self.inner.nt_to_dos_path(nt_path)
        })
    }

    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
        // Solo se pliegan las mayúsculas ASCII, que el SCM también da por iguales: el plegado
        // Unicode junta nombres que para Windows son servicios distintos (`IKEEXT` y el mismo
        // con el signo Kelvin, U+212A), y la respuesta de uno serviría para el otro (auditoría
        // de la fase 1, F-8b8a199a8d). Lo peor que pasa así es repetir una consulta.
        self.remember(&self.services, name.to_ascii_lowercase(), || {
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
        self.remember(&self.folders, folder, || self.inner.known_folder(folder))
    }

    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        // Lo guardado es de un archivo, no de una ruta: vale mientras en ella siga ese. Sin poder saberlo, no
        // se usa ni se guarda.
        let Ok(stamp) = self.inner.file_stamp(path) else {
            return self.inner.program_identity(path);
        };
        if let Some((of, answer)) = self.identities.borrow().get(path)
            && *of == stamp
        {
            return answer.clone();
        }
        let answer = self.inner.program_identity(path);
        // Si ha cambiado mientras se leía, no se sabe de cuál es.
        if self.inner.file_stamp(path) == Ok(stamp) {
            self.store(
                &self.identities,
                path.to_path_buf(),
                (stamp, answer.clone()),
            );
        }
        answer
    }
}

/// Una sonda que no pregunta nada: todo queda "no se pudo comprobar", con el motivo. Para lo que
/// pasa de un tope (los dueños de `rewall status`): lo que no se comprueba nunca sale "no
/// instalado".
pub(crate) struct Unchecked(pub ProbeReason);

impl Unchecked {
    fn error(&self, what: ProbeSubject) -> ProbeError {
        ProbeError {
            what,
            reason: self.0.clone(),
        }
    }
}

impl SystemProbe for Unchecked {
    fn file_stamp(&self, _: &Path) -> Result<Option<FileStamp>, ProbeError> {
        Err(self.error(ProbeSubject::AnyIdentity))
    }
    fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
        Err(self.error(ProbeSubject::AnyExists))
    }
    fn nt_to_dos_path(&self, _: &str) -> Result<Option<PathBuf>, ProbeError> {
        Err(self.error(ProbeSubject::AnyDosPath))
    }
    fn service_state(&self, _: &str) -> Result<ServiceState, ProbeError> {
        Err(self.error(ProbeSubject::AnyService))
    }
    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
        Err(self.error(ProbeSubject::InstalledPrograms))
    }
    fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
        Err(self.error(ProbeSubject::AnyFolder))
    }
    fn program_identity(&self, _: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
        Err(self.error(ProbeSubject::AnyIdentity))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rewall_model::{WindowsCode, WindowsError};
    use std::cell::Cell;

    #[derive(Default)]
    struct Counter {
        calls: Cell<usize>,
    }

    impl SystemProbe for Counter {
        fn file_stamp(
            &self,
            _: &std::path::Path,
        ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
            Ok(None)
        }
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
    fn la_que_se_renueva_vuelve_a_preguntar_pasado_un_tiempo() {
        let counter = Counter::default();
        let start = Instant::now();
        let mut probe = RenewedProbe::new(&counter, start);
        let last = start + CACHE_TTL - Duration::from_secs(1);
        for now in [start, last, start + CACHE_TTL, last + CACHE_TTL] {
            let _ = probe.at(now).service_state("BFE");
        }
        assert_eq!(counter.calls.get(), 2);
        // Lo que no cabe se sigue sabiendo después de renovarla.
        for i in 0..MAX_ENTRIES + 10 {
            let path = format!(r"C:\{i}.exe");
            let _ = probe.at(last + CACHE_TTL).file_exists(Path::new(&path));
        }
        assert_eq!(probe.not_stored(), 10);
        let _ = probe.at(start + 10 * CACHE_TTL).service_state("BFE");
        assert_eq!(probe.not_stored(), 10);
        assert!(probe.cache.files.borrow().is_empty());
    }

    /// Un error de Windows con este mensaje.
    fn windows(message: &str) -> WindowsError {
        WindowsError {
            code: WindowsCode::Unquoted,
            message: message.to_owned(),
        }
    }

    /// Responde con lo que le preguntan: rutas y textos tan largos como la pregunta.
    struct Echo;

    impl SystemProbe for Echo {
        fn file_stamp(
            &self,
            _: &std::path::Path,
        ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
            Ok(None)
        }
        fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
            Ok(true)
        }
        fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
            Ok(Some(PathBuf::from(nt_path)))
        }
        fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
            Err(ProbeError {
                what: ProbeSubject::Service {
                    name: name.to_owned(),
                },
                reason: ProbeReason::windows_message(name),
            })
        }
        fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
            Ok(Vec::new())
        }
        fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
            Ok(None)
        }
        fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
            let text = path.to_string_lossy().into_owned();
            Ok(Some(ProgramIdentity {
                version: Some(rewall_model::probe::VersionInfo {
                    description: Some(text.clone()),
                    ..Default::default()
                }),
                signature: rewall_model::probe::Signature::Unknown {
                    reason: SignatureReason::Windows(windows(&text)),
                },
            }))
        }
    }

    /// Los bytes de los textos y las rutas que guardan los mapas, contados aquí, sin mirar
    /// cómo los cuenta la sonda.
    fn retained(cached: &CachedProbe<'_>) -> usize {
        let path = |p: &PathBuf| p.as_os_str().len();
        let text = |t: &Option<String>| t.as_ref().map_or(0, String::len);
        let error = |e: &ProbeError| match (&e.what, &e.reason) {
            (ProbeSubject::Service { name }, ProbeReason::Windows(w)) => {
                name.len() + w.message.len()
            }
            other => panic!("`Echo` no da ese error: {other:?}"),
        };
        let reason = |r: &SignatureReason| match r {
            SignatureReason::Windows(w) => w.message.len(),
            other => panic!("`Echo` no da ese motivo: {other:?}"),
        };
        let files: usize = cached
            .files
            .borrow()
            .iter()
            .map(|(k, v)| path(k) + v.as_ref().err().map_or(0, error))
            .sum();
        let dos: usize = cached
            .dos_paths
            .borrow()
            .iter()
            .map(|(k, v)| {
                k.len()
                    + match v {
                        Ok(p) => p.as_ref().map_or(0, path),
                        Err(e) => error(e),
                    }
            })
            .sum();
        let services: usize = cached
            .services
            .borrow()
            .iter()
            .map(|(k, v)| k.len() + v.as_ref().err().map_or(0, error))
            .sum();
        let identities: usize = cached
            .identities
            .borrow()
            .iter()
            .map(|(k, (_, v))| {
                path(k)
                    + match v {
                        Ok(Some(id)) => {
                            id.version.as_ref().map_or(0, |v| {
                                text(&v.description)
                                    + text(&v.product)
                                    + text(&v.company)
                                    + text(&v.version)
                            }) + match &id.signature {
                                rewall_model::probe::Signature::Valid { signer, .. } => {
                                    text(signer)
                                }
                                rewall_model::probe::Signature::Invalid {
                                    signer,
                                    reason: r,
                                    ..
                                } => text(signer) + reason(r),
                                rewall_model::probe::Signature::Unknown { reason: r } => reason(r),
                                rewall_model::probe::Signature::Unsigned { .. } => 0,
                            }
                        }
                        Ok(None) => 0,
                        Err(e) => error(e),
                    }
            })
            .sum();
        files + dos + services + identities
    }

    #[test]
    fn la_memoria_que_guarda_tiene_tope_en_bytes() {
        // Auditoría de la fase 1, F-e51df0231a (W5): rutas de 16 KiB, como el `appId` de un
        // programa en una ruta muy larga. Se mide lo que guardan los mapas, en bytes; se mira
        // cada pocas preguntas para cortar pronto si no hay tope.
        let echo = Echo;
        let cached = CachedProbe::new(&echo);
        let long = "x".repeat(16 * 1024);
        for i in 0..MAX_ENTRIES {
            let nt = format!(r"\device\harddiskvolume2\{i}\{long}.exe");
            let _ = cached.nt_to_dos_path(&nt);
            let _ = cached.program_identity(Path::new(&nt));
            let _ = cached.file_exists(Path::new(&nt));
            let _ = cached.service_state(&nt);
            if i % 16 == 0 {
                let bytes = retained(&cached);
                assert!(bytes <= MAX_CACHED_BYTES, "{bytes} bytes tras {i} rutas");
            }
        }
        assert!(retained(&cached) <= MAX_CACHED_BYTES);
        // Lo que no cabe se sigue respondiendo bien, y se cuenta.
        let nt = format!(r"\device\harddiskvolume2\otra\{long}.exe");
        assert_eq!(cached.nt_to_dos_path(&nt), Ok(Some(PathBuf::from(&nt))));
        assert!(cached.not_stored() > 0);
        // Las respuestas normales siguen cabiendo cuando hay sitio.
        let counter = Counter::default();
        let small = CachedProbe::new(&counter);
        for _ in 0..2 {
            let _ = small.nt_to_dos_path(r"\device\harddiskvolume2\windows\system32\curl.exe");
        }
        assert_eq!(counter.calls.get(), 1);
        assert_eq!(small.not_stored(), 0);
    }

    #[test]
    fn la_sonda_que_no_comprueba_nada_siempre_da_error() {
        let probe = Unchecked(ProbeReason::TooManyOwners);
        assert!(probe.file_exists(Path::new("C:\\x")).is_err());
        assert!(probe.uninstall_entries().is_err());
        assert_eq!(
            probe.service_state("x").unwrap_err().reason,
            ProbeReason::TooManyOwners
        );
    }

    /// Un SCM de mentira con un solo servicio, `IKEEXT`. Compara los nombres sin distinguir
    /// mayúsculas solo en ASCII: lo único que la caché puede dar por igual sin preguntar, porque
    /// el SCM de Windows también lo pliega.
    struct Scm;

    impl SystemProbe for Scm {
        fn file_stamp(
            &self,
            _: &std::path::Path,
        ) -> Result<Option<rewall_model::FileStamp>, rewall_model::ProbeError> {
            Ok(None)
        }
        fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
            Ok(false)
        }
        fn nt_to_dos_path(&self, _: &str) -> Result<Option<PathBuf>, ProbeError> {
            Ok(None)
        }
        fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
            Ok(if name.eq_ignore_ascii_case("IKEEXT") {
                ServiceState::Present {
                    running: true,
                    start_type: rewall_model::StartType::Automatic,
                }
            } else {
                ServiceState::Missing
            })
        }
        fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
            Ok(Vec::new())
        }
        fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
            Ok(None)
        }
        fn program_identity(&self, _: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
            Ok(None)
        }
    }

    #[test]
    fn regresion_un_servicio_con_letras_unicode_no_contamina_a_otro() {
        // Auditoría de la fase 1, F-8b8a199a8d: con el signo Kelvin (U+212A) en lugar de la K,
        // la minúscula Unicode de los dos nombres es `ikeext`, pero para Windows son servicios
        // distintos. La respuesta del que no existe no puede servir para el de verdad: saldría
        // "no instalado" (W2, A5).
        let scm = Scm;
        let cached = CachedProbe::new(&scm);
        assert_eq!(
            cached.service_state("I\u{212A}EEXT").unwrap(),
            ServiceState::Missing
        );
        assert!(matches!(
            cached.service_state("IKEEXT").unwrap(),
            ServiceState::Present { .. }
        ));
        // Y al revés.
        let cached = CachedProbe::new(&scm);
        assert!(matches!(
            cached.service_state("ikeext").unwrap(),
            ServiceState::Present { .. }
        ));
        assert_eq!(
            cached.service_state("I\u{212A}EEXT").unwrap(),
            ServiceState::Missing
        );
    }

    /// En la ruta, el archivo `0`: su identidad dice su número.
    struct Swapped(Cell<u64>);

    impl SystemProbe for Swapped {
        fn file_exists(&self, _: &Path) -> Result<bool, ProbeError> {
            Ok(true)
        }
        fn nt_to_dos_path(&self, _: &str) -> Result<Option<PathBuf>, ProbeError> {
            Ok(None)
        }
        fn service_state(&self, _: &str) -> Result<ServiceState, ProbeError> {
            Ok(ServiceState::Missing)
        }
        fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
            Ok(Vec::new())
        }
        fn known_folder(&self, _: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
            Ok(None)
        }
        fn program_identity(&self, _: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
            Ok(Some(ProgramIdentity {
                version: Some(rewall_model::probe::VersionInfo {
                    version: Some(self.0.get().to_string()),
                    ..Default::default()
                }),
                signature: Signature::Unsigned {
                    catalog_checked: true,
                },
            }))
        }
        fn file_stamp(&self, _: &Path) -> Result<Option<FileStamp>, ProbeError> {
            Ok(Some(FileStamp {
                volume: 1,
                id: u128::from(self.0.get()),
                size: 1,
                created: rewall_model::UtcTime(1),
                changed: rewall_model::UtcTime(1),
            }))
        }
    }

    /// F-2924274510: la identidad guardada es la de un archivo, no la de una ruta.
    #[test]
    fn la_identidad_guardada_no_vale_para_otro_archivo_en_la_misma_ruta() {
        let pc = Swapped(Cell::new(1));
        let cached = CachedProbe::new(&pc);
        let version = || {
            let identity = cached.program_identity(Path::new(r"C:\x.exe"));
            identity.unwrap().unwrap().version.unwrap().version.unwrap()
        };
        assert_eq!(version(), "1");
        pc.0.set(2);
        assert_eq!(version(), "2");
    }
}
