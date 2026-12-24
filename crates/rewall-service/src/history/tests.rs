//! El historial con un disco y un reloj falsos. Lo que se espera sale de `PLANS.md` ("Servicio (fase 2)", R13,
//! R17, D19, D21 y CA8) y de lo que se decidió en el prompt 26.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rewall_diag::{
    Connection, Diagnosis, DropGroup, DropGroups, EventClass, FilterSummary, IdentityStatus,
    Program, Verdict,
};
use rewall_ipc::{BlockId, HistoryPage, PageLimit};
use rewall_model::{
    Direction, FolderProblem, Guid, Key, NetEvent, NetEventKind, ProgramIdentity, Signature,
    SignatureSource, UtcTime, WindowsCode,
};

use super::*;

const MINUTE: u64 = 60;
const DAY: u64 = 24 * 60 * MINUTE;
const MB: usize = 1_000_000;
/// 2026-12-22 00:00:00 UTC.
const TODAY: u64 = 1_797_897_600;

const ME: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";
const SYSTEM: &str = "S-1-5-18";
const JAVA: &str = r"\device\harddiskvolume2\java.exe";
const CURL: &str = r"\device\harddiskvolume2\curl.exe";

// --- El PC falso ---

/// Los archivos de la carpeta, que siguen ahí al reiniciar el servicio.
#[derive(Clone, Default)]
struct Disk(Arc<Mutex<Files>>);

#[derive(Default)]
struct Files {
    files: BTreeMap<String, Vec<u8>>,
    /// Lo que cabe. `None`, lo que sea.
    room: Option<usize>,
    /// Lo que se está usando y no se deja leer.
    locked: bool,
    /// No se puede saber qué hay en la carpeta.
    unlisted: bool,
    /// Lo más que ha llegado a ocupar.
    most: usize,
    writes: usize,
}

impl Files {
    fn bytes(&self) -> usize {
        self.files.values().map(Vec::len).sum()
    }

    /// Como en Windows: si no cabe todo, se queda escrito lo que cupo.
    fn write(&mut self, name: &str, at: usize, bytes: &[u8]) -> io::Result<()> {
        self.writes += 1;
        let file = self.files.entry(name.to_owned()).or_default();
        file.truncate(at);
        assert_eq!(file.len(), at, "no deja huecos");
        let free = self.room.map(|room| room.saturating_sub(self.bytes()));
        let fits = free.unwrap_or(usize::MAX).min(bytes.len());
        let file = self.files.entry(name.to_owned()).or_default();
        file.extend_from_slice(&bytes[..fits]);
        self.most = self.most.max(self.bytes());
        if fits < bytes.len() {
            return Err(io::ErrorKind::StorageFull.into());
        }
        Ok(())
    }
}

impl Disk {
    fn lock(&self) -> MutexGuard<'_, Files> {
        self.0.lock().expect("sin pánicos")
    }

    fn names(&self) -> Vec<String> {
        self.lock().files.keys().cloned().collect()
    }

    /// Todo lo escrito, para buscar en ello.
    fn text(&self) -> String {
        let files = self.lock();
        let all: Vec<u8> = files.files.values().flatten().copied().collect();
        String::from_utf8_lossy(&all).into_owned()
    }

    fn only_file(&self) -> (String, Vec<u8>) {
        let files = self.lock();
        assert_eq!(files.files.len(), 1);
        let (name, bytes) = files.files.first_key_value().expect("uno");
        (name.clone(), bytes.clone())
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        self.lock().files.insert(name.to_owned(), bytes.to_vec());
    }
}

impl Storage for Disk {
    fn names(&self) -> io::Result<Vec<String>> {
        if self.lock().unlisted {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Disk::names(self))
    }

    fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let files = self.lock();
        if files.locked {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        files
            .files
            .get(name)
            .cloned()
            .ok_or(io::ErrorKind::NotFound.into())
    }

    fn read_at(&self, name: &str, from: u64, len: usize) -> io::Result<Vec<u8>> {
        let from = usize::try_from(from).expect("cabe");
        let all = Storage::read(self, name)?;
        all.get(from..from + len)
            .map(<[u8]>::to_vec)
            .ok_or(io::ErrorKind::UnexpectedEof.into())
    }

    fn write_at(&self, name: &str, from: u64, bytes: &[u8]) -> io::Result<()> {
        let from = usize::try_from(from).expect("cabe");
        self.lock().write(name, from, bytes)
    }

    /// El nuevo se escribe aparte y después sustituye al que había.
    fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let mut files = self.lock();
        let written = files.write("nuevo", 0, bytes);
        let new = files.files.remove("nuevo").expect("recién escrito");
        written?;
        files.files.insert(name.to_owned(), new);
        Ok(())
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        let removed = self.lock().files.remove(name);
        removed.map(drop).ok_or(io::ErrorKind::NotFound.into())
    }
}

/// Un PC con su disco y su reloj, en segundos Unix.
#[derive(Clone)]
struct Pc {
    disk: Disk,
    clock: Arc<AtomicU64>,
}

impl Pc {
    fn new() -> Self {
        Self {
            disk: Disk::default(),
            clock: Arc::new(AtomicU64::new(TODAY)),
        }
    }

    /// Arranca el servicio.
    fn start(&self) -> History {
        self.start_with(Ok(Arc::new(self.disk.clone())))
    }

    fn start_with(&self, disk: Result<Arc<dyn Storage>, FolderProblem>) -> History {
        let clock = Arc::clone(&self.clock);
        History::open(disk, Box::new(move || time(clock.load(Ordering::Relaxed))))
    }

    fn now(&self) -> u64 {
        self.clock.load(Ordering::Relaxed)
    }

    fn set(&self, seconds: u64) {
        self.clock.store(seconds, Ordering::Relaxed);
    }

    fn wait(&self, seconds: u64) {
        self.set(self.now() + seconds);
    }

    /// Un bloqueo de `app`, de `user`, por el filtro `filter`, ahora.
    fn block(&self, history: &mut History, user: Option<&str>, app: &str, filter: &str) -> BlockId {
        let (group, diagnosis) = self.explained(user, app, filter, 443);
        history.record(&group, &diagnosis).expect("se guarda")
    }

    fn explained(
        &self,
        user: Option<&str>,
        app: &str,
        filter: &str,
        port: u16,
    ) -> (DropGroup, Diagnosis) {
        let event = event(self.now(), user, app, port);
        let diagnosis = diagnosis(&event, filter);
        let mut groups = DropGroups::new();
        groups.add_classified(event, EventClass::Relevant, false);
        (groups.groups()[0].clone(), diagnosis)
    }
}

fn time(seconds: u64) -> UtcTime {
    UtcTime::from_unix_seconds(i64::try_from(seconds).expect("cabe"))
}

fn event(at: u64, user: Option<&str>, app: &str, port: u16) -> NetEvent {
    NetEvent {
        time: time(at),
        kind: NetEventKind::ClassifyDrop {
            filter_id: 7,
            layer_id: 48,
            direction: Direction::Outbound,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        },
        ip_protocol: Some(6),
        local_addr: None,
        remote_addr: Some([192, 0, 2, 1].into()),
        local_port: None,
        remote_port: Some(port),
        app_id: Some(app.to_owned()),
        user_sid: user.map(str::to_owned),
        package_sid: None,
    }
}

/// Una explicación de lo más corta, salvo por la descripción del filtro.
fn diagnosis(event: &NetEvent, filter: &str) -> Diagnosis {
    Diagnosis {
        program: Program {
            nt_path: event.app_id.clone(),
            ..Program::default()
        },
        verdict: Verdict::Blocked,
        connection: Some(Connection {
            time: event.time,
            direction: Some(Direction::Outbound),
            ip_protocol: event.ip_protocol,
            local_addr: None,
            local_port: None,
            remote_addr: event.remote_addr,
            remote_port: event.remote_port,
        }),
        query: None,
        filter_id: Some(7),
        layer: None,
        filter: Some(FilterSummary {
            filter_id: 7,
            key: Key::Guid(Guid::from_u128(7)),
            name: filter.to_owned(),
            description: "Línea 1\nLínea 2 ".repeat(50),
            action: "FWP_ACTION_BLOCK".to_owned(),
            callout_key: None,
            flags: String::new(),
            weight_range: 0,
            effective_weight: 1,
            persistent: false,
            boot_time: false,
            disabled: false,
            conditions: Vec::new(),
        }),
        sublayer: None,
        provider: None,
        strength: None,
        arbitration: None,
        owner: None,
        others: None,
        simulation: Vec::new(),
        case: None,
        actions: Vec::new(),
        notes: Vec::new(),
    }
}

/// Un programa distinto por número.
fn app(number: usize) -> String {
    format!(r"\device\harddiskvolume2\programa-{number}.exe")
}

fn all_of(history: &History, viewer: &Viewer) -> Vec<BlockEntry> {
    let mut entries = Vec::new();
    let mut from = None;
    loop {
        let page = history.page(viewer, from, PageLimit::MAX);
        assert_eq!(page.skipped, 0);
        entries.extend(page.entries);
        from = page.next;
        if from.is_none() {
            return entries;
        }
    }
}

fn all(history: &History) -> Vec<BlockEntry> {
    all_of(history, &Viewer::Administrator)
}

fn apps(entries: &[BlockEntry]) -> Vec<&str> {
    let apps = entries
        .iter()
        .map(|e| e.diagnosis.program.nt_path.as_deref());
    apps.map(|app| app.expect("tiene programa")).collect()
}

fn me() -> Viewer {
    Viewer::User(ME.to_owned())
}

// --- Escribir y volver a leer ---

/// CA8: sobrevive a reiniciar el servicio.
#[test]
fn lo_guardado_sigue_igual_al_reiniciar() {
    let pc = Pc::new();
    let mut history = pc.start();
    let first = pc.block(&mut history, Some(ME), JAVA, "uno");
    pc.wait(5);
    let second = pc.block(&mut history, Some(SYSTEM), CURL, "dos");
    pc.wait(5);
    assert!(history.repeated(first, time(pc.now())));
    let before = all(&history);
    assert_eq!(before.len(), 2);
    let java = &before[1];
    assert_eq!((java.id, java.count), (first, 2));
    assert_eq!(
        (java.first_seen, java.last_seen),
        (time(TODAY), time(TODAY + 10))
    );
    assert_eq!(java.diagnosis, pc_diagnosis(TODAY, JAVA, "uno"));
    history.close();
    assert_eq!(all(&history), before, "escribirlo no lo cambia");

    let history = pc.start();
    assert_eq!(all(&history), before);
    let status = history.status();
    assert_eq!((status.problem, status.damaged, status.lost), (None, 0, 0));
    // El siguiente no repite un número.
    let mut history = history;
    let third = pc.block(&mut history, Some(ME), CURL, "uno");
    assert!(third > second && second > first);
}

fn pc_diagnosis(at: u64, app: &str, filter: &str) -> Diagnosis {
    diagnosis(&event(at, Some(ME), app, 443), filter)
}

/// CA7: el mismo programa, por la misma causa, es una entrada con sus veces, vaya a donde vaya y aunque el
/// servicio se reinicie. Por otra causa, o de otro usuario, es otra.
#[test]
fn un_programa_que_reintenta_es_una_sola_entrada() {
    let pc = Pc::new();
    let mut history = pc.start();
    let id = pc.block(&mut history, Some(ME), JAVA, "uno");
    for port in 0..200 {
        let (group, diagnosis) = pc.explained(Some(ME), JAVA, "uno", port);
        assert_eq!(history.record(&group, &diagnosis), Some(id));
        assert!(history.repeated(id, time(pc.now())));
    }
    history.close();
    let mut history = pc.start();
    pc.wait(DAY);
    // Windows no distingue las mayúsculas de una ruta.
    let upper = JAVA.to_ascii_uppercase();
    assert_eq!(pc.block(&mut history, Some(ME), &upper, "uno"), id);
    let entries = all(&history);
    assert_eq!((entries.len(), entries[0].count), (1, 402));
    assert_eq!(entries[0].first_seen, time(TODAY));
    assert_eq!(entries[0].last_seen, time(TODAY + DAY));
    // La explicación es la última.
    let last = entries[0].diagnosis.connection.as_ref().expect("la lleva");
    assert_eq!(last.time, time(TODAY + DAY));

    let others = [
        pc.block(&mut history, Some(ME), JAVA, "dos"),
        pc.block(&mut history, Some(ME), CURL, "uno"),
        pc.block(&mut history, Some(OTHER), JAVA, "uno"),
        pc.block(&mut history, Some(SYSTEM), JAVA, "uno"),
        pc.block(&mut history, None, JAVA, "uno"),
    ];
    assert_eq!(all(&history).len(), 1 + others.len());
}

/// Se escribe por tandas, y un programa que no para no llena el disco ni lo gasta.
#[test]
fn se_escribe_por_tandas_y_lo_justo() {
    let pc = Pc::new();
    let mut history = pc.start();
    let quiet = pc.block(&mut history, Some(ME), CURL, "uno");
    let id = pc.block(&mut history, Some(ME), JAVA, "uno");
    history.tick();
    assert_eq!(pc.disk.lock().writes, 0, "no a cada bloqueo");
    pc.wait(2 * MINUTE);
    history.tick();
    assert_eq!(pc.disk.lock().writes, 1, "los dos juntos");
    history.tick();
    pc.wait(30 * MINUTE);
    history.tick();
    assert_eq!(pc.disk.lock().writes, 1, "sin nada nuevo, no se escribe");

    let steps = 20 * DAY / 10;
    for _ in 0..steps {
        pc.wait(10);
        assert!(history.repeated(id, time(pc.now())));
        history.tick();
    }
    let writes = pc.disk.lock().writes;
    assert!(
        writes <= usize::try_from(20 * DAY / MINUTE).unwrap() + 100,
        "{writes}"
    );
    assert!(pc.disk.lock().most < MB, "{}", pc.disk.lock().most);
    history.close();
    let entries = all(&pc.start());
    assert_eq!(entries[0].id, id);
    assert_eq!(entries[0].count, 1 + steps);
    assert_eq!(entries[1].id, quiet);
}

// --- Lo que se lee roto ---

/// Un corte de luz deja la última línea a medias. En cualquier punto.
#[test]
fn una_linea_cortada_se_salta_y_se_cuenta() {
    let pc = Pc::new();
    let mut history = pc.start();
    for number in 0..3 {
        pc.block(&mut history, Some(ME), &app(number), "uno");
    }
    history.close();
    let whole = all(&history);
    let (name, bytes) = pc.disk.only_file();
    let ends: Vec<usize> = (0..bytes.len()).filter(|i| bytes[*i] == b'\n').collect();
    assert_eq!(ends.len(), 3, "una línea por entrada");
    for cut in (0..bytes.len()).step_by(13).chain(ends.iter().copied()) {
        let copy = Pc::new();
        copy.disk.put(&name, &bytes[..cut]);
        let history = copy.start();
        // Sin su final de línea, pero entera, también vale.
        let complete = ends.iter().filter(|end| **end <= cut).count();
        let entries = all(&history);
        assert_eq!(entries, whole[3 - complete..], "cortado en {cut}");
        let starts = [0, ends[0] + 1, ends[1] + 1];
        let clean = starts.contains(&cut) || ends.contains(&cut);
        assert_eq!(history.status().damaged, u64::from(!clean), "en {cut}");
    }
}

#[test]
fn una_linea_corrupta_no_se_lleva_a_las_demas() {
    let pc = Pc::new();
    let mut history = pc.start();
    for number in 0..5 {
        pc.block(&mut history, Some(ME), &app(number), "uno");
    }
    history.close();
    let (name, bytes) = pc.disk.only_file();
    let lines: Vec<&[u8]> = bytes.split_inclusive(|b| *b == b'\n').collect();
    let zeros = vec![0u8; 4096];
    let half = &lines[3][..lines[3].len() / 2];
    let deep = "[".repeat(100_000);
    let mixed = [
        lines[0],
        b"\xff\xfe no es UTF-8\n",
        lines[1],
        b"{\"block\":{\"id\":1}}\n{\"otra\":{}}\n",
        deep.as_bytes(),
        b"\n\n",
        lines[2],
        half,
        lines[4],
        lines[1],
        zeros.as_slice(),
    ]
    .concat();
    pc.disk.put(&name, &mixed);
    pc.disk.put("no-es-del-historial.txt", b"x");
    let mut history = pc.start();
    let entries = all(&history);
    assert_eq!(apps(&entries), [app(2), app(1), app(0)]);
    // La mitad de la cuarta se ha llevado a la quinta, que iba detrás en la misma línea.
    assert_eq!(history.status().damaged, 6);
    // Y se sigue escribiendo como siempre.
    pc.block(&mut history, Some(ME), JAVA, "uno");
    history.close();
    let entries = all(&pc.start());
    assert_eq!(apps(&entries), [JAVA, &app(2), &app(1), &app(0)]);
    assert!(
        pc.disk
            .names()
            .contains(&"no-es-del-historial.txt".to_owned())
    );
}

/// Un antivirus puede tener ocupado un archivo un momento: no por eso se borra.
#[test]
fn lo_que_no_se_puede_leer_no_se_borra() {
    let pc = Pc::new();
    let mut history = pc.start();
    pc.block(&mut history, Some(ME), JAVA, "uno");
    history.close();
    let before = pc.disk.names();
    pc.disk.lock().locked = true;
    let mut history = pc.start();
    assert_eq!(history.status().damaged, 1);
    assert_eq!(all(&history), []);
    pc.disk.lock().locked = false;
    pc.block(&mut history, Some(ME), CURL, "uno");
    pc.wait(DAY);
    history.tick();
    history.close();
    assert!(pc.disk.names().contains(&before[0]));
    assert_eq!(apps(&all(&pc.start())), [CURL, JAVA]);
}

/// Sin saber qué archivos hay, no se escribe: podría ser encima de uno de ellos.
#[test]
fn si_no_se_sabe_que_hay_en_la_carpeta_no_se_escribe_en_ella() {
    let pc = Pc::new();
    let mut history = pc.start();
    pc.block(&mut history, Some(ME), JAVA, "uno");
    history.close();
    let before = pc.disk.only_file();
    pc.disk.lock().unlisted = true;
    let mut history = pc.start();
    pc.block(&mut history, Some(ME), CURL, "uno");
    pc.wait(2 * MINUTE);
    history.tick();
    assert_eq!(apps(&all(&history)), [CURL], "sigue en memoria");
    let problem = history.status().problem;
    assert!(matches!(problem, Some(HistoryProblem::Disk { .. })));
    history.close();
    assert!(history.status().problem.is_some());
    pc.disk.lock().unlisted = false;
    assert_eq!(pc.disk.only_file(), before);
    assert_eq!(apps(&all(&pc.start())), [JAVA]);
}

// --- Disco lleno, o sin disco ---

#[test]
fn con_el_disco_lleno_sigue_en_memoria_y_se_escribe_cuando_hay_sitio() {
    let pc = Pc::new();
    let mut history = pc.start();
    pc.block(&mut history, Some(ME), &app(0), "uno");
    history.close();
    // Cabe la mitad del siguiente.
    let used = pc.disk.lock().bytes();
    pc.disk.lock().room = Some(used + used / 2);
    let second = pc.block(&mut history, Some(ME), &app(1), "uno");
    pc.wait(2 * MINUTE);
    history.tick();
    let status = history.status();
    let full = status.problem.expect("lo dice");
    assert!(matches!(full, HistoryProblem::Disk { .. }), "{full:?}");
    assert_eq!(apps(&all(&history)), [app(1), app(0)], "se sigue viendo");
    assert!(history.repeated(second, time(pc.now())));

    // Si se corta ahora, lo que ya estaba sigue ahí.
    assert_eq!(apps(&all(&pc.start())), [app(0)]);

    pc.disk.lock().room = None;
    pc.wait(2 * MINUTE);
    history.tick();
    assert_eq!(history.status().problem, None);
    let entries = all(&pc.start());
    assert_eq!(apps(&entries), [app(1), app(0)]);
    assert_eq!(entries[0].count, 2);
    assert_eq!(pc.start().status().damaged, 0, "sin restos de lo cortado");
}

/// Sin sitio en el disco, tampoco se llena la memoria: salen los más antiguos, y se cuentan.
#[test]
fn sin_disco_la_memoria_tiene_tope() {
    let full = Pc::new();
    full.disk.lock().room = Some(0);
    let none = Pc::new();
    let mut histories = [
        (full.start(), full),
        (none.start_with(Err(FolderProblem::ForeignOwner)), none),
    ];
    for (history, pc) in &mut histories {
        for number in 0..5000 {
            pc.wait(1);
            pc.block(history, Some(ME), &app(number), "uno");
            history.tick();
            assert!(history.in_memory <= 4 * MB, "{}", history.in_memory);
        }
        let entries = all(history);
        assert!(entries.len() > 100 && entries.len() < 5000);
        assert_eq!(apps(&entries)[0], app(4999), "lo último sí está");
        let lost = usize::try_from(history.status().lost).unwrap();
        assert_eq!(lost + entries.len(), 5000);
        history.close();
        assert!(history.status().problem.is_some());
        assert_eq!(pc.disk.lock().bytes(), 0);
    }
    let problem = histories[1].0.status().problem;
    let expected = FolderProblem::ForeignOwner;
    assert_eq!(problem, Some(HistoryProblem::Folder { why: expected }));
}

// --- Los dos límites (D21) ---

#[test]
fn nunca_ocupa_mas_de_10_mb_y_se_va_lo_mas_antiguo() {
    let pc = Pc::new();
    let mut history = pc.start();
    let total = 12_000;
    for number in 0..total {
        pc.wait(1);
        pc.block(&mut history, Some(ME), &app(number), "uno");
        history.tick();
    }
    history.close();
    assert!(pc.disk.lock().most <= 10 * MB, "{}", pc.disk.lock().most);
    let kept = all(&history);
    assert!(pc.disk.lock().bytes() > 7 * MB, "se aprovecha");
    // Lo que queda es lo último, sin huecos.
    let expected: Vec<String> = (0..total).rev().map(app).take(kept.len()).collect();
    assert_eq!(apps(&kept), expected);
    assert!(kept.len() < total);
    assert_eq!(all(&pc.start()), kept);
}

/// Una entrada con una ruta larguísima no cabe con las demás, pero no las echa a todas.
#[test]
fn lo_enorme_tambien_cabe_en_los_limites() {
    let pc = Pc::new();
    let mut history = pc.start();
    for number in 0..60 {
        let long = format!("{}{}", app(number), "ñ".repeat(32_000));
        let (group, mut diagnosis) = pc.explained(Some(ME), &long, "uno", 443);
        diagnosis.program.path = Some(long.clone());
        diagnosis.program.name = Some(long.clone());
        history.record(&group, &diagnosis);
        history.tick();
    }
    history.close();
    assert!(pc.disk.lock().most <= 10 * MB);
    assert!(all(&history).len() > 20);
}

/// Se cuentan desde la última vez. Lo caducado se borra también del disco.
#[test]
fn a_los_30_dias_se_borra() {
    let pc = Pc::new();
    let mut history = pc.start();
    pc.block(&mut history, Some(ME), CURL, "uno");
    let alive = pc.block(&mut history, Some(ME), JAVA, "uno");
    for _ in 0..29 {
        pc.wait(DAY);
        assert!(history.repeated(alive, time(pc.now())));
        history.tick();
    }
    assert_eq!(apps(&all(&history)), [JAVA, CURL], "a los 29 días sigue");
    for _ in 0..3 {
        pc.wait(DAY);
        assert!(history.repeated(alive, time(pc.now())));
        history.tick();
    }
    let entries = all(&history);
    assert_eq!(apps(&entries), [JAVA]);
    assert_eq!((entries[0].count, entries[0].first_seen), (33, time(TODAY)));
    let written = pc.disk.text();
    assert!(!written.contains("curl.exe"), "queda en el disco");

    // También con el PC apagado mientras tanto.
    history.close();
    pc.wait(31 * DAY);
    let history = pc.start();
    assert_eq!(all(&history), []);
    assert_eq!(pc.disk.names(), [""; 0]);
}

/// Otra cuenta (P1) no puede borrar el historial de los demás con miles de programas inventados.
#[test]
fn un_usuario_no_echa_el_historial_de_otro() {
    let pc = Pc::new();
    pc.disk.lock().room = None;
    let mut history = pc.start();
    for number in 0..20 {
        pc.block(&mut history, Some(ME), &app(number), "mío");
    }
    history.close();
    let mine = all_of(&history, &me());
    for number in 0..12_000 {
        pc.wait(1);
        pc.block(&mut history, Some(OTHER), &app(number), "suyo");
        history.tick();
    }
    assert_eq!(all_of(&history, &me()), mine);
    // Tampoco de la memoria, con el disco lleno.
    let pc = Pc::new();
    pc.disk.lock().room = Some(0);
    let mut history = pc.start();
    for number in 0..20 {
        pc.block(&mut history, Some(ME), &app(number), "mío");
    }
    for number in 0..5000 {
        pc.wait(1);
        pc.block(&mut history, Some(OTHER), &app(number), "suyo");
    }
    assert_eq!(all_of(&history, &me()).len(), 20);
}

/// Lo que se echa se vuelve a explicar si se repite: quien avisa de que se repite se entera de que ya no está.
#[test]
fn lo_que_ya_no_esta_no_se_cuenta_como_repetido() {
    let pc = Pc::new();
    let mut history = pc.start();
    let id = pc.block(&mut history, Some(ME), JAVA, "uno");
    assert!(history.repeated(id, time(pc.now())));
    history.close();
    pc.wait(31 * DAY);
    history.tick();
    assert!(!history.repeated(id, time(pc.now())));
    let again = pc.block(&mut history, Some(ME), JAVA, "uno");
    assert!(again > id);
    assert_eq!(all(&history)[0].count, 1);
}

/// Un aviso de antes lleva a su bloqueo o a ninguno, nunca a otro, aunque el historial se haya vaciado o solo
/// estuviera en memoria.
#[test]
fn un_numero_no_se_reutiliza() {
    let pc = Pc::new();
    let without_disk = || pc.start_with(Err(FolderProblem::ForeignOwner));
    let old = pc.block(&mut without_disk(), Some(ME), JAVA, "uno");
    pc.wait(MINUTE);
    assert!(pc.block(&mut without_disk(), Some(ME), JAVA, "uno") > old);

    let mut history = pc.start();
    let old = pc.block(&mut history, Some(ME), JAVA, "uno");
    history.close();
    pc.wait(31 * DAY);
    let mut history = pc.start();
    assert_eq!(all(&history), []);
    assert!(pc.block(&mut history, Some(ME), JAVA, "uno") > old);
}

// --- El reloj va hacia atrás ---

#[test]
fn si_el_reloj_va_hacia_atras_no_se_pierde_nada() {
    let pc = Pc::new();
    let mut history = pc.start();
    let java = pc.block(&mut history, Some(ME), JAVA, "uno");
    pc.block(&mut history, Some(ME), CURL, "uno");
    pc.wait(2 * MINUTE);
    history.tick();
    // Dos años: la pila de la placa está gastada.
    let wrong = TODAY - 730 * DAY;
    pc.set(wrong);
    assert!(history.repeated(java, time(wrong)));
    let third = pc.block(&mut history, Some(ME), &app(3), "uno");
    history.tick();
    history.close();
    let mut history = pc.start();
    let entries = all(&history);
    assert_eq!(
        apps(&entries),
        [&app(3), CURL, JAVA],
        "por orden de llegada"
    );
    assert_eq!(entries[2].count, 2);
    assert_eq!(entries[2].last_seen, time(wrong), "la última vez es ahora");
    assert!(entries.iter().all(|e| e.first_seen <= e.last_seen));
    // Los números siguen creciendo.
    let fourth = pc.block(&mut history, Some(ME), &app(4), "uno");
    assert!(fourth > third);
    for _ in 0..40 {
        pc.wait(MINUTE);
        assert!(history.repeated(fourth, time(pc.now())));
        history.tick();
    }
    history.close();
    assert_eq!(all(&pc.start())[0].count, 41, "se sigue escribiendo");

    // Y una hora, como al cambiarlo a mano.
    pc.set(TODAY);
    let mut history = pc.start();
    let id = pc.block(&mut history, Some(ME), JAVA, "dos");
    pc.set(TODAY - 60 * MINUTE);
    assert!(history.repeated(id, time(pc.now())));
    history.tick();
    pc.wait(2 * MINUTE);
    history.tick();
    let entry = &all(&pc.start())[0];
    assert_eq!((entry.id, entry.count), (id, 2), "no espera una hora");
}

// --- Consultar por páginas, y quién ve qué (D19) ---

fn ids(page: &HistoryPage) -> Vec<BlockId> {
    page.entries.iter().map(|entry| entry.id).collect()
}

#[test]
fn se_consulta_por_paginas_de_lo_mas_nuevo_a_lo_mas_antiguo() {
    let pc = Pc::new();
    let mut history = pc.start();
    let mut mine = Vec::new();
    for number in 0..10 {
        mine.push(pc.block(&mut history, Some(ME), &app(number), "uno"));
        pc.block(&mut history, Some(OTHER), &app(number), "uno");
        if number == 4 {
            history.close();
        }
    }
    mine.reverse();
    let limit = PageLimit::new(4).unwrap();
    let first = history.page(&me(), None, limit);
    assert_eq!(
        (ids(&first), first.next),
        (mine[..4].to_vec(), Some(mine[4]))
    );
    // Lo que llega o se repite mientras tanto no cambia las páginas siguientes.
    let new = pc.block(&mut history, Some(ME), JAVA, "uno");
    assert!(history.repeated(mine[9], time(pc.now())));
    let second = history.page(&me(), first.next, limit);
    assert_eq!(
        (ids(&second), second.next),
        (mine[4..8].to_vec(), Some(mine[8]))
    );
    let third = history.page(&me(), second.next, limit);
    assert_eq!((ids(&third), third.next), (mine[8..].to_vec(), None));

    // Uno que no está, o que es de otro: el siguiente de los suyos.
    let next = |from: BlockId| ids(&history.page(&me(), Some(from), limit))[0];
    assert_eq!(next(BlockId(u64::MAX)), new);
    assert_eq!(next(BlockId(mine[3].0 + 1)), mine[3]);
    let before = history.page(&me(), Some(BlockId(mine[9].0 - 1)), limit);
    assert_eq!(before, HistoryPage::default());
}

/// D19: cada usuario, lo suyo y lo del sistema; el administrador, todo. Ante la duda, solo el administrador.
#[test]
fn cada_usuario_ve_solo_lo_suyo_y_lo_del_sistema() {
    let pc = Pc::new();
    let mut history = pc.start();
    let service = "S-1-5-80-1-2-3-4-5";
    let owners = [
        (Some(ME), "mío"),
        (Some(OTHER), "de otro"),
        (Some(SYSTEM), "de SYSTEM"),
        (Some("S-1-5-19"), "de LOCAL SERVICE"),
        (Some("S-1-5-20"), "de NETWORK SERVICE"),
        (Some(service), "de un servicio"),
        (None, "sin SID"),
        (Some(""), "vacío"),
        (Some("S-1-5-7"), "anónimo"),
        // Uno que empieza como el suyo o como los del sistema.
        (Some("S-1-5-21-1-2-3-10011"), "parecido"),
        (Some("S-1-5-181"), "tampoco es SYSTEM"),
    ];
    for (user, app) in owners {
        pc.block(&mut history, user, app, "uno");
    }
    // El núcleo de Windows no es un archivo: ningún programa puede llamarse así.
    pc.block(&mut history, None, "System", "uno");
    let system = [
        "System",
        "de un servicio",
        "de NETWORK SERVICE",
        "de LOCAL SERVICE",
        "de SYSTEM",
    ];
    history.close();
    // También al volver a leerlo.
    for history in [history, pc.start()] {
        let seen = |sid: &str| {
            let entries = all_of(&history, &Viewer::User(sid.to_owned()));
            entries
                .iter()
                .map(|e| e.diagnosis.program.nt_path.clone().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(seen(ME), [&system[..], &["mío"]].concat());
        assert_eq!(seen(OTHER), [&system[..], &["de otro"]].concat());
        assert_eq!(seen("S-1-5-21-9"), system);
        assert_eq!(seen(""), system, "sin identificar, solo lo del sistema");
        assert_eq!(all(&history).len(), owners.len() + 1);
    }
}

/// Los mensajes de Windows no dependen del idioma en el que se guardaron, y un problema se dice en el suyo.
#[test]
fn un_problema_de_disco_lleva_lo_que_dice_windows() {
    let reason = disk_reason(&io::Error::from_raw_os_error(112));
    let rewall_model::ProbeReason::Windows(error) = &reason else {
        panic!("{reason:?}");
    };
    assert_eq!(error.code, WindowsCode::Win32(112));
    assert!(!error.message.is_empty());
}

// --- Auditoría de la fase 2 ---

/// F-3f1ba352fa: un número no vuelve a usarse, aunque lo que lo tenía no llegara al disco y hubiera más
/// bloqueos nuevos que segundos.
#[test]
fn un_numero_no_se_reutiliza_al_reiniciar_aunque_no_se_guardara() {
    let pc = Pc::new();
    let memory = || Err(FolderProblem::ForeignOwner);
    let mut before = pc.start_with(memory());
    let used: Vec<BlockId> = (0..100)
        .map(|i| pc.block(&mut before, Some(ME), &app(i), "uno"))
        .collect();
    pc.wait(1);
    let mut after = pc.start_with(memory());
    let next = pc.block(&mut after, Some(ME), CURL, "uno");
    assert!(used.iter().all(|id| id.0 < next.0), "{next:?} ya se usó");
}

/// Un programa firmado por `signer`, o sin firma.
fn signed(signer: Option<&str>) -> Option<IdentityStatus> {
    let signature = match signer {
        Some(signer) => Signature::Valid {
            signer: Some(signer.to_owned()),
            source: SignatureSource::Embedded,
        },
        None => Signature::Unsigned {
            catalog_checked: true,
        },
    };
    Some(IdentityStatus::Known(ProgramIdentity {
        version: None,
        signature,
    }))
}

/// X-d274f9b37a: en la misma ruta puede haber otro archivo. Lo bloqueado de uno no pasa a otro.
#[test]
fn otro_archivo_en_la_misma_ruta_es_otra_entrada() {
    let pc = Pc::new();
    let mut history = pc.start();
    let block = |history: &mut History, identity: Option<IdentityStatus>| {
        let (group, mut diagnosis) = pc.explained(Some(ME), JAVA, "uno", 443);
        diagnosis.program.identity = identity;
        history.record(&group, &diagnosis).expect("se guarda")
    };
    let unsigned = block(&mut history, signed(None));
    pc.wait(90);
    let trusted = block(&mut history, signed(Some("Editor de confianza")));
    assert_ne!(unsigned, trusted);
    pc.wait(90);
    // Tampoco al volver a arrancar, ni si de uno no se sabe quién es.
    history.close();
    let mut history = pc.start();
    assert_eq!(block(&mut history, signed(None)), unsigned);
    let unknown = block(&mut history, None);
    assert_ne!(unknown, unsigned);
    assert_ne!(unknown, trusted);
    let entries = all(&history);
    let entry = |id| entries.iter().find(|e| e.id == id).expect("sigue");
    assert_eq!(entry(unsigned).count, 2);
    assert_eq!(entry(unsigned).diagnosis.program.identity, signed(None));
    assert_eq!(entry(trusted).count, 1);
}

/// F-03678ca73a: los números de lo propio no dicen cuántos bloqueos de otros usuarios ha habido en medio.
#[test]
fn los_numeros_no_cuentan_los_bloqueos_de_otros() {
    let gap = |others: usize| {
        let pc = Pc::new();
        let mut history = pc.start();
        let first = pc.block(&mut history, Some(ME), JAVA, "uno");
        for number in 0..others {
            pc.block(&mut history, Some(OTHER), &app(number), "uno");
        }
        pc.wait(MINUTE);
        let second = pc.block(&mut history, Some(ME), CURL, "uno");
        second.0 - first.0
    };
    assert_eq!(gap(0), gap(20));

    // Tampoco si el reloj no avanza entre ellos.
    let pc = Pc::new();
    let mut history = pc.start();
    let ids: Vec<BlockId> = (0..10)
        .map(|i| pc.block(&mut history, Some(ME), &app(i), "uno"))
        .collect();
    assert!(ids.windows(2).all(|pair| pair[1] > pair[0]));
    assert!(ids.windows(2).any(|pair| pair[1].0 - pair[0].0 > 1));
}

/// Con el reloj atrasado siguen sin contarlos: los números avanzan con él desde donde iban.
#[test]
fn con_el_reloj_atrasado_los_numeros_tampoco_cuentan_los_de_otros() {
    let gap = |others: usize| {
        let pc = Pc::new();
        let mut history = pc.start();
        let first = pc.block(&mut history, Some(ME), JAVA, "uno");
        pc.set(TODAY - 60 * MINUTE);
        pc.block(&mut history, Some(ME), CURL, "uno");
        for number in 0..others {
            pc.block(&mut history, Some(OTHER), &app(number), "uno");
        }
        pc.wait(MINUTE);
        let last = pc.block(&mut history, Some(ME), &app(99), "uno");
        last.0 - first.0
    };
    assert_eq!(gap(0), gap(20));

    // Tampoco al arrancar con el reloj por detrás de lo guardado.
    let gap = |others: usize| {
        let pc = Pc::new();
        let mut history = pc.start();
        let first = pc.block(&mut history, Some(ME), JAVA, "uno");
        history.close();
        pc.set(TODAY - 60 * MINUTE);
        let mut history = pc.start();
        for number in 0..others {
            pc.block(&mut history, Some(OTHER), &app(number), "uno");
        }
        pc.wait(MINUTE);
        let last = pc.block(&mut history, Some(ME), CURL, "uno");
        last.0 - first.0
    };
    assert_eq!(gap(1), gap(20));
}
