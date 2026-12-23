//! Cuándo avisar, con un reloj y un disco falsos. Lo que se espera sale de `PLANS.md` (R14, R15, CA7 y
//! D28) y del prompt 27.

use std::collections::{BTreeMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rewall_diag::{Connection, Diagnosis, IdentityStatus, LayerSummary, Program, Verdict};
use rewall_ipc::{BlockId, ProgramPath, Refusal};
use rewall_model::{
    Direction, Key, ProgramIdentity, Signature, SignatureSource, UtcTime, wellknown,
};

use super::*;
use crate::history::{Owner, Storage};

const ME: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";
const JAVA: &str = r"\device\harddiskvolume2\java.exe";
const REAL: &str = r"\device\harddiskvolume2\program files\real\real.exe";

/// Los archivos de la carpeta del historial, que siguen ahí al reiniciar.
#[derive(Clone, Default)]
pub(crate) struct Disk(pub(crate) Arc<Mutex<BTreeMap<String, Vec<u8>>>>);

impl Disk {
    pub(crate) fn storage(&self) -> Option<Arc<dyn Storage>> {
        Some(Arc::new(self.clone()))
    }

    fn put(&self, name: &str, bytes: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .insert(name.to_owned(), bytes.to_vec());
    }
}

impl Storage for Disk {
    fn names(&self) -> io::Result<Vec<String>> {
        Ok(self.0.lock().unwrap().keys().cloned().collect())
    }

    fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let files = self.0.lock().unwrap();
        files
            .get(name)
            .cloned()
            .ok_or(io::ErrorKind::NotFound.into())
    }

    fn read_at(&self, name: &str, from: u64, len: usize) -> io::Result<Vec<u8>> {
        let from = usize::try_from(from).unwrap();
        let all = self.read(name)?;
        let part = all.get(from..from + len).map(<[u8]>::to_vec);
        part.ok_or(io::ErrorKind::UnexpectedEof.into())
    }

    fn write_at(&self, name: &str, from: u64, bytes: &[u8]) -> io::Result<()> {
        let mut files = self.0.lock().unwrap();
        let file = files.entry(name.to_owned()).or_default();
        file.truncate(usize::try_from(from).unwrap());
        file.extend_from_slice(bytes);
        Ok(())
    }

    fn replace(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.put(name, bytes);
        Ok(())
    }

    fn remove(&self, name: &str) -> io::Result<()> {
        let removed = self.0.lock().unwrap().remove(name);
        removed.map(drop).ok_or(io::ErrorKind::NotFound.into())
    }
}

/// Un bloqueo de `app`, como lo da el historial.
struct Block {
    id: u64,
    app: String,
    owner: Owner,
    direction: Option<Direction>,
    publisher: Option<&'static str>,
    protected: bool,
}

impl Block {
    fn new(id: u64, app: &str) -> Self {
        Self {
            id,
            app: app.to_owned(),
            owner: Owner::User(ME.to_owned()),
            direction: Some(Direction::Outbound),
            publisher: None,
            protected: false,
        }
    }

    fn of(mut self, user: &str) -> Self {
        self.owner = Owner::User(user.to_owned());
        self
    }

    fn diagnosis(&self) -> Diagnosis {
        let identity = self.publisher.map(|signer| {
            IdentityStatus::Known(ProgramIdentity {
                version: None,
                signature: Signature::Valid {
                    signer: Some(signer.to_owned()),
                    source: SignatureSource::Embedded,
                },
            })
        });
        Diagnosis {
            program: Program {
                nt_path: Some(self.app.clone()),
                identity,
                ..Program::default()
            },
            verdict: Verdict::Blocked,
            connection: Some(Connection {
                time: UtcTime(0),
                direction: self.direction,
                ip_protocol: Some(6),
                local_addr: None,
                local_port: None,
                remote_addr: None,
                remote_port: None,
            }),
            query: None,
            filter_id: None,
            layer: None,
            filter: None,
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

    /// Lo recibe: la primera vez que el historial lo tiene si `new`.
    fn tell(&self, alerts: &mut Alerts, new: bool, now: Instant) {
        let diagnosis = self.diagnosis();
        let blocked = Blocked {
            id: BlockId(self.id),
            new,
            owner: self.owner.clone(),
            diagnosis: &diagnosis,
            protected: self.protected,
        };
        alerts.blocked(&blocked, now);
    }
}

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// Lo que sale de cada segundo desde `from` hasta `to`, con su segundo.
fn run(alerts: &mut Alerts, start: Instant, from: u64, to: u64) -> Vec<(u64, Delivery)> {
    (from..=to)
        .flat_map(|second| {
            let due = alerts.due(start + secs(second));
            due.into_iter().map(move |delivery| (second, delivery))
        })
        .collect()
}

fn shows(sent: &[(u64, Delivery)]) -> Vec<u64> {
    sent.iter()
        .filter_map(|(_, d)| match &d.alert {
            Alert::Show(named) => Some(named.id.0),
            _ => None,
        })
        .collect()
}

fn summaries(sent: &[(u64, Delivery)]) -> Vec<(Vec<u64>, u64)> {
    sent.iter()
        .filter_map(|(_, d)| match &d.alert {
            Alert::Many { blocks, more } => Some((blocks.iter().map(|b| b.id.0).collect(), *more)),
            _ => None,
        })
        .collect()
}

/// CA7 y R15.
#[test]
fn un_programa_que_reintenta_mil_veces_da_un_solo_aviso() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    Block::new(1, JAVA).tell(&mut alerts, true, start);
    let mut sent = Vec::new();
    for i in 1..=1000u64 {
        let now = start + Duration::from_millis(500 * i);
        alerts.repeated(BlockId(1), now);
        sent.extend(alerts.due(now).into_iter().map(|d| (i / 2, d)));
    }
    assert_eq!(shows(&sent), [1]);
    assert!(summaries(&sent).is_empty());
    let updates: Vec<u64> = sent
        .iter()
        .filter(|(_, d)| matches!(d.alert, Alert::Update(_)))
        .map(|(second, _)| *second)
        .collect();
    assert!(!updates.is_empty(), "la cuenta se pone al día");
    assert!(updates.windows(2).all(|w| w[1] - w[0] >= 60), "{updates:?}");
}

#[test]
fn el_mismo_programa_por_otra_causa_vuelve_a_avisar() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    Block::new(1, JAVA).tell(&mut alerts, true, start);
    assert_eq!(shows(&run(&mut alerts, start, 0, 10)), [1]);
    Block::new(2, JAVA).tell(&mut alerts, true, start + secs(600));
    assert_eq!(shows(&run(&mut alerts, start, 600, 610)), [2]);
}

#[test]
fn veinte_programas_a_la_vez_son_un_resumen() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    for id in 1..=20 {
        Block::new(id, &format!("{id}.exe")).tell(&mut alerts, true, start);
    }
    let sent = run(&mut alerts, start, 0, 600);
    assert_eq!(sent.len(), 1, "{sent:?}");
    let (blocks, more) = summaries(&sent).remove(0);
    assert_eq!(more, 0);
    assert_eq!(blocks, (1..=20).collect::<Vec<_>>());
    assert!(sent[0].0 <= 3, "enseguida");
}

#[test]
fn dos_programas_a_la_vez_salen_cada_uno() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    Block::new(1, "a.exe").tell(&mut alerts, true, start);
    Block::new(2, "b.exe").tell(&mut alerts, true, start);
    assert_eq!(shows(&run(&mut alerts, start, 0, 10)), [1, 2]);
}

#[test]
fn no_pasa_de_tres_por_minuto_y_lo_que_sobra_sale_junto() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    let mut sent = Vec::new();
    for second in 0..300u64 {
        if second % 5 == 0 {
            let id = second / 5 + 1;
            Block::new(id, &format!("{id}.exe")).tell(&mut alerts, true, start + secs(second));
        }
        sent.extend(run(&mut alerts, start, second, second));
    }
    sent.extend(run(&mut alerts, start, 300, 400));
    let times: Vec<u64> = sent.iter().map(|(second, _)| *second).collect();
    for (i, from) in times.iter().enumerate() {
        let inside = times[i..].iter().filter(|t| **t < from + 60).count();
        assert!(inside <= 3, "{times:?}");
    }
    let named: Vec<u64> = shows(&sent)
        .into_iter()
        .chain(summaries(&sent).into_iter().flat_map(|(blocks, _)| blocks))
        .collect();
    let more: u64 = summaries(&sent).iter().map(|(_, more)| more).sum();
    assert_eq!(named.len() as u64 + more, 60);
    assert_eq!(
        named.iter().collect::<HashSet<_>>().len(),
        named.len(),
        "sin repetir"
    );
}

#[test]
fn al_reiniciar_no_repite_lo_ya_avisado() {
    let disk = Disk::default();
    let start = Instant::now();
    let mut alerts = Alerts::open(disk.storage());
    Block::new(1, JAVA).tell(&mut alerts, true, start);
    assert_eq!(shows(&run(&mut alerts, start, 0, 10)), [1]);
    alerts.close();

    let mut alerts = Alerts::open(disk.storage());
    Block::new(1, JAVA).tell(&mut alerts, false, start + secs(20));
    alerts.repeated(BlockId(1), start + secs(20));
    assert_eq!(run(&mut alerts, start, 20, 200), []);
}

#[test]
fn lo_que_quedo_sin_avisar_al_parar_sale_al_repetirse() {
    let disk = Disk::default();
    let start = Instant::now();
    let mut alerts = Alerts::open(disk.storage());
    Block::new(1, JAVA).tell(&mut alerts, true, start);
    alerts.close();

    let mut alerts = Alerts::open(disk.storage());
    alerts.repeated(BlockId(1), start + secs(20));
    assert_eq!(shows(&run(&mut alerts, start, 20, 40)), [1]);
}

#[test]
fn un_programa_silenciado_no_avisa_hasta_que_se_vuelve_a_avisar() {
    let disk = Disk::default();
    let start = Instant::now();
    let program = ProgramPath::new(JAVA).unwrap();
    let mut alerts = Alerts::open(disk.storage());
    alerts.mute(ME, &program).unwrap();
    assert!(alerts.is_muted(ME, JAVA));
    assert!(!alerts.is_muted(OTHER, JAVA));

    Block::new(1, JAVA).tell(&mut alerts, true, start);
    Block::new(2, JAVA).of(OTHER).tell(&mut alerts, true, start);
    let sent = run(&mut alerts, start, 0, 10);
    assert_eq!(shows(&sent), [2], "solo el de quien no lo ha silenciado");
    alerts.close();

    let mut alerts = Alerts::open(disk.storage());
    assert!(alerts.is_muted(ME, JAVA), "se recuerda");
    alerts.repeated(BlockId(1), start + secs(20));
    assert_eq!(run(&mut alerts, start, 20, 40), []);
    alerts.unmute(ME, &program);
    alerts.repeated(BlockId(1), start + secs(50));
    assert_eq!(shows(&run(&mut alerts, start, 50, 60)), [1]);
}

#[test]
fn se_silencia_sin_mirar_las_mayusculas() {
    let mut alerts = Alerts::open(None);
    let program = ProgramPath::new(r"\Device\HarddiskVolume2\Java.EXE").unwrap();
    alerts.mute(ME, &program).unwrap();
    assert!(alerts.is_muted(ME, JAVA));
}

#[test]
fn silenciar_mientras_espera_quita_el_aviso() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    Block::new(1, JAVA).tell(&mut alerts, true, start);
    alerts.mute(ME, &ProgramPath::new(JAVA).unwrap()).unwrap();
    assert_eq!(run(&mut alerts, start, 0, 10), []);
}

#[test]
fn los_silenciados_tienen_tope_por_usuario() {
    let mut alerts = Alerts::open(None);
    let mute = |alerts: &mut Alerts, user: &str, i: u32| {
        let program = ProgramPath::new(format!(r"\device\harddiskvolume2\{i}.exe")).unwrap();
        alerts.mute(user, &program)
    };
    let refused = (0..1000).find(|i| mute(&mut alerts, ME, *i).is_err());
    let limit = refused.expect("hay tope");
    assert!(limit >= 100, "caben los de un usuario normal");
    assert_eq!(mute(&mut alerts, ME, limit), Err(Refusal::TooManyMuted));
    assert_eq!(mute(&mut alerts, ME, 0), Ok(()), "ya estaba");
    assert_eq!(mute(&mut alerts, OTHER, 0), Ok(()), "otro tiene su sitio");

    // Y en bytes: rutas enormes.
    let long = "x".repeat(30_000);
    let refused = (0..100).find(|i| {
        let program = ProgramPath::new(format!("{long}{i}")).unwrap();
        alerts.mute(OTHER, &program).is_err()
    });
    assert!(refused.is_some());
}

#[test]
fn los_bloqueos_de_entrada_no_avisan() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    let mut inbound = Block::new(1, "a.exe");
    inbound.direction = Some(Direction::Inbound);
    inbound.tell(&mut alerts, true, start);
    // Escuchar es para recibir conexiones, aunque el evento no diga el sentido.
    let listen = Block::new(2, "b.exe");
    let mut diagnosis = listen.diagnosis();
    diagnosis.connection.as_mut().unwrap().direction = Some(Direction::Other(0));
    let layer = wellknown::FWPM_LAYER_ALE_AUTH_LISTEN_V4;
    diagnosis.layer = Some(LayerSummary {
        layer_id: 40,
        key: Key::Guid(layer),
        name: String::new(),
        discard: false,
    });
    let blocked = Blocked {
        id: BlockId(2),
        new: true,
        owner: listen.owner.clone(),
        diagnosis: &diagnosis,
        protected: false,
    };
    alerts.blocked(&blocked, start);
    alerts.repeated(BlockId(1), start);
    alerts.repeated(BlockId(2), start);
    assert_eq!(run(&mut alerts, start, 0, 10), []);

    // Sin sentido (una capacidad de una app de la Store), sí.
    let mut unknown = Block::new(3, "c.exe");
    unknown.direction = None;
    unknown.tell(&mut alerts, true, start + secs(20));
    assert_eq!(shows(&run(&mut alerts, start, 20, 30)), [3]);
}

/// El de un programa real sale aunque otro invente miles (punto 5 del prompt 27).
#[test]
fn con_miles_de_programas_inventados_sale_el_de_uno_real() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    for id in 1..=10_000 {
        Block::new(id, &format!("{id}.exe")).tell(&mut alerts, true, start);
    }
    let mut installed = Block::new(20_001, REAL);
    installed.protected = true;
    installed.tell(&mut alerts, true, start);
    let mut signed = Block::new(20_002, r"\device\harddiskvolume2\users\me\appdata\x\x.exe");
    signed.publisher = Some("Otro editor");
    signed.tell(&mut alerts, true, start);

    let sent = run(&mut alerts, start, 0, 10);
    assert_eq!(sent.len(), 1);
    let (blocks, more) = summaries(&sent).remove(0);
    assert!(blocks.contains(&20_001), "el instalado: {blocks:?}");
    assert!(blocks.contains(&20_002), "el firmado por otro: {blocks:?}");
    assert_eq!(blocks.len() as u64 + more, 10_002);
    assert!(blocks.len() <= 64, "cabe en un aviso");
}

#[test]
fn la_inundacion_de_un_usuario_no_retrasa_el_aviso_de_otro() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    let mut sent = Vec::new();
    for second in 0..60u64 {
        for i in 0..50 {
            let id = second * 100 + i + 1;
            Block::new(id, &format!("{id}.exe")).tell(&mut alerts, true, start + secs(second));
        }
        if second == 30 {
            Block::new(1_000_000, JAVA)
                .of(OTHER)
                .tell(&mut alerts, true, start + secs(second));
        }
        sent.extend(run(&mut alerts, start, second, second));
    }
    let other = Owner::User(OTHER.to_owned());
    let at = sent.iter().find(|(_, d)| d.to == other).map(|(s, _)| *s);
    assert!(at.is_some_and(|at| at <= 33), "{at:?}");
}

#[test]
fn a_cada_usuario_le_llega_lo_suyo() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    Block::new(1, "a.exe").tell(&mut alerts, true, start);
    Block::new(2, "b.exe")
        .of(OTHER)
        .tell(&mut alerts, true, start);
    let mut system = Block::new(3, "svchost.exe");
    system.owner = Owner::System;
    system.tell(&mut alerts, true, start);
    let mut unknown = Block::new(4, "c.exe");
    unknown.owner = Owner::Unknown;
    unknown.tell(&mut alerts, true, start);
    let sent = run(&mut alerts, start, 0, 10);
    let to: BTreeMap<u64, Owner> = sent
        .iter()
        .map(|(_, d)| match &d.alert {
            Alert::Show(named) => (named.id.0, d.to.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(to[&1], Owner::User(ME.to_owned()));
    assert_eq!(to[&2], Owner::User(OTHER.to_owned()));
    assert_eq!(to[&3], Owner::System);
    assert_eq!(to[&4], Owner::Unknown);
}

#[test]
fn un_estado_corrupto_no_impide_avisar() {
    let start = Instant::now();
    for bytes in [
        &b"{esto no es json"[..],
        b"",
        b"{\"muted\":3}",
        &vec![b'['; 1 << 20],
    ] {
        let disk = Disk::default();
        disk.put(STATE_FILE, bytes);
        let mut alerts = Alerts::open(disk.storage());
        Block::new(1, JAVA).tell(&mut alerts, true, start);
        assert_eq!(shows(&run(&mut alerts, start, 0, 10)), [1]);
    }
}

/// Lo que hay sin avisar tiene tope también en el archivo.
#[test]
fn el_estado_guardado_no_crece_sin_tope() {
    let disk = Disk::default();
    let start = Instant::now();
    let mut alerts = Alerts::open(disk.storage());
    let long = "x".repeat(30_000);
    for id in 1..=5000 {
        Block::new(id, &format!("{long}{id}")).tell(&mut alerts, true, start);
    }
    alerts.close();
    let size = disk.read(STATE_FILE).unwrap().len();
    assert!(size <= 1024 * 1024, "{size}");
}

/// Lo que se recuerda de los bloqueos sin avisar tiene tope, repartido: una cuenta no borra lo de otra.
#[test]
fn la_inundacion_de_un_usuario_no_olvida_lo_de_otro() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    let program = ProgramPath::new(JAVA).unwrap();
    alerts.mute(OTHER, &program).unwrap();
    Block::new(1, JAVA).of(OTHER).tell(&mut alerts, true, start);
    let long = "x".repeat(30_000);
    for id in 2..2000 {
        Block::new(id, &format!("{long}{id}")).tell(&mut alerts, true, start);
    }
    alerts.unmute(OTHER, &program);
    alerts.repeated(BlockId(1), start);
    let sent = run(&mut alerts, start, 0, 10);
    let other = Owner::User(OTHER.to_owned());
    assert!(sent.iter().any(|(_, d)| d.to == other), "{}", sent.len());
}

/// Rutas enormes no hacen crecer la memoria sin tope (R35).
#[test]
fn lo_que_espera_y_lo_avisado_tienen_tope_de_bytes() {
    const TOPE: usize = 512 * 1024;
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    let long = "x".repeat(30_000);
    for id in 1..2000 {
        Block::new(id, &format!("{long}{id}")).tell(&mut alerts, true, start);
    }
    let waiting: usize = alerts
        .channels
        .values()
        .flat_map(|channel| channel.pending.values())
        .map(|pending| pending.program.len())
        .sum();
    assert!(waiting <= TOPE, "{waiting}");
    // Uno a uno, para que se recuerden como avisados.
    for id in 2000..2600 {
        let at = start + secs(100 * id);
        Block::new(id, &format!("{long}{id}")).tell(&mut alerts, true, at);
        alerts.due(at + GATHER);
    }
    let shown: usize = alerts.shown.values().map(|shown| shown.program.len()).sum();
    assert!(shown <= TOPE, "{shown}");
}

/// Los que un resumen solo cuenta no se dan por avisados: si siguen, salen en otro.
#[test]
fn los_que_el_resumen_no_nombra_salen_despues_si_siguen() {
    let start = Instant::now();
    let mut alerts = Alerts::open(None);
    for id in 1..=40 {
        Block::new(id, &format!("{id}.exe")).tell(&mut alerts, true, start);
    }
    let sent = run(&mut alerts, start, 0, 10);
    let (named, more) = summaries(&sent).remove(0);
    assert_eq!((named.len(), more), (32, 8));
    for id in 1..=40 {
        alerts.repeated(BlockId(id), start + secs(20));
    }
    let sent = run(&mut alerts, start, 20, 40);
    let (rest, more) = summaries(&sent).remove(0);
    assert_eq!((rest, more), ((33..=40).collect(), 0));
}
