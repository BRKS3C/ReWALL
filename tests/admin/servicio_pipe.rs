//! El servicio de verdad atendiendo su pipe, y `rewall` **sin administrador** preguntándole (prompt 29,
//! CA7). Con la instalación de prueba de `servicio.rs`, cuyo pipe lleva su nombre: nunca el de una
//! instalación real.
//!
//! El cliente es este mismo ejecutable, lanzado sin administrador, con la biblioteca de `rewall`.

use std::io::{BufRead as _, BufReader};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rewall_cli::{LiveSystem, exit};
use rewall_ipc::client;
use rewall_ipc::{ChangeRequest, Notice, ProgramPath, QueryRequest, Refusal, Response};
use rewall_model::{FolderProblem, Lang};
use rewall_sys::pipe::{ConnectError, Endpoint, PipeClient};
use rewall_sys::test_support::unelevated::Unelevated;
use rewall_sys::wfp::test_support::TestBlockSession;
use serde_json::{Value, json};

use crate::require_admin;
use crate::servicio::{PLENTY, Trial, wait_until};
use crate::servicio_descartes::connect_blocked;

/// Los descartes llegan por lotes de un segundo, hay que explicarlos y el aviso se junta con los siguientes.
const ALERTED: Duration = Duration::from_secs(8);

/// Lo que hace este ejecutable como cliente: `pipe:<orden>:<servicio>:<argumentos>`.
const ORDER: &str = "pipe:";

fn connect(service: &str) -> Result<PipeClient, ConnectError> {
    let mut pipe = PipeClient::connect(&Endpoint::of_service(service), PLENTY)?;
    client::handshake(&mut pipe.within(PLENTY)).expect("misma versión");
    Ok(pipe)
}

/// Pide silenciar un programa y dice qué le contestan.
fn mute(service: &str) -> Response {
    let mut pipe = connect(service).expect("conecta");
    let change = ChangeRequest::Mute {
        program: ProgramPath::new(r"C:\juego\juego.exe").expect("es una ruta"),
    };
    client::send_change(&mut pipe.within(PLENTY), &change).expect("sale");
    client::read_response(&mut pipe.within(PLENTY)).expect("contesta")
}

fn say(what: &Value) {
    println!("\n{ORDER}{what}");
}

/// No es un test: es lo que hace este ejecutable cuando otro lo lanza con [`ORDER`]. Es el único que no exige
/// administrador si se le lanza así, porque su gracia es no tenerlo.
#[test]
fn cliente_del_servicio_en_otro_proceso() {
    let Some(order) = std::env::args().find_map(|arg| Some(arg.strip_prefix(ORDER)?.to_owned()))
    else {
        return require_admin();
    };
    let mut parts = order.splitn(3, ':');
    let mut part = || parts.next().unwrap_or_default().to_owned();
    let (what, service, rest) = (part(), part(), part());
    assert!(!rewall_sys::wfp::is_elevated(), "sin administrador");
    match what.as_str() {
        "rewall" => {
            let sys = LiveSystem::with_lang(Lang::Es).asking(&service);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let args = rest.split('|').map(Into::into);
            let code = rewall_cli::run(args, &mut out, &mut err, &sys);
            let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
            say(&json!({"code": code, "out": text(&out), "err": text(&err)}));
        }
        "silencia" => say(&json!(
            mute(&service) == Response::Refused(Refusal::NotAllowed)
        )),
        "avisos" => {
            let mut pipe = connect(&service).expect("conecta");
            client::send_query(&mut pipe.within(PLENTY), &QueryRequest::Subscribe).expect("sale");
            let answer = client::read_response(&mut pipe.within(PLENTY)).expect("contesta");
            say(&json!(answer == Response::Subscribed));
            // Hasta que el servicio para y cierra.
            while let Ok(notice) = client::read_notice(&mut pipe.unlimited()) {
                say(&serde_json::to_value(&notice).expect("JSON"));
            }
            say(&json!("fin"));
        }
        other => panic!("orden desconocida: {other}"),
    }
}

/// Un cliente sin administrador, y lo que va diciendo.
struct Client {
    process: Unelevated,
    said: Receiver<String>,
}

impl Client {
    fn launch(order: &str, service: &str, rest: &str) -> Self {
        let own = std::env::current_exe().expect("este ejecutable");
        let order = format!("{ORDER}{order}:{service}:{rest}");
        let test = "servicio_pipe::cliente_del_servicio_en_otro_proceso";
        let args = ["--exact", test, "--nocapture", &order];
        let (process, output) = Unelevated::spawn(&own, &args).expect("arranca el cliente");
        let (sender, said) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                let _ = sender.send(line);
            }
        });
        Self { process, said }
    }

    /// Lo siguiente que dice con [`say`]. Si termina sin decir nada, el test falla con lo que escribió.
    fn says(&self) -> Value {
        let deadline = Instant::now() + PLENTY;
        let mut all = String::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.said.recv_timeout(left) {
                Ok(line) => match line.strip_prefix(ORDER) {
                    Some(said) => return serde_json::from_str(said).expect("JSON"),
                    None => all.push_str(&format!("{line}\n")),
                },
                Err(_) => {
                    let code = self.process.wait(Duration::from_secs(1));
                    panic!("el cliente no contesta (salida: {code:x?}):\n{all}")
                }
            }
        }
    }
}

/// `rewall` sin administrador: el código de salida y las dos salidas.
fn rewall(service: &str, args: &[&str]) -> (u8, String, String) {
    let said = Client::launch("rewall", service, &args.join("|")).says();
    let code = said["code"]
        .as_u64()
        .and_then(|code| u8::try_from(code).ok());
    let text = |key: &str| said[key].as_str().unwrap_or_default().to_owned();
    (code.expect("código"), text("out"), text("err"))
}

/// El servicio de verdad, cuando ya atiende su pipe.
fn serving() -> Trial {
    let trial = Trial::installed();
    wait_until("que atienda el pipe", || connect(&trial.name).is_ok());
    trial
}

fn gone(trial: &Trial) {
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
    let after = PipeClient::connect(&Endpoint::of_service(&trial.name), Duration::ZERO);
    assert!(
        matches!(after, Err(ConnectError::NotRunning)),
        "queda su pipe"
    );
}

fn own_name() -> String {
    let own = std::env::current_exe().expect("este ejecutable");
    let name = own.file_name().expect("nombre").to_string_lossy();
    name.to_lowercase()
}

/// CA7 y R13 de principio a fin: sesenta intentos son una entrada en `rewall log` y un solo aviso, todo sin
/// administrador. Y `status`, `why` y `why --last` preguntan al servicio.
#[test]
fn el_bloqueo_repetido_sale_una_vez_en_rewall_log_y_da_un_solo_aviso() {
    require_admin();
    let trial = serving();
    let listening = Client::launch("avisos", &trial.name, "");
    assert_eq!(listening.says(), json!(true), "suscrito");
    // Que la suscripción del servicio a WFP esté lista.
    thread::sleep(Duration::from_secs(3));

    let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
    for _ in 0..50 {
        connect_blocked();
    }
    thread::sleep(ALERTED);
    for _ in 0..10 {
        connect_blocked();
    }
    thread::sleep(ALERTED);

    let own = own_name();
    let (code, out, err) = rewall(&trial.name, &["log", "--json"]);
    assert_eq!((code, err.as_str()), (exit::OK, ""), "{out}");
    let log: Value = serde_json::from_str(&out).expect("es JSON");
    let is_mine = |diagnosis: &Value| {
        let path = diagnosis["program"]["nt_path"].as_str();
        path.is_some_and(|path| path.to_lowercase().ends_with(&own))
    };
    let entries = log["entries"].as_array().expect("lista");
    let mine: Vec<&Value> = entries
        .iter()
        .filter(|entry| is_mine(&entry["diagnosis"]))
        .collect();
    assert_eq!(mine.len(), 1, "{mine:?}");
    assert!(
        mine[0]["count"].as_u64() >= Some(60),
        "{}",
        mine[0]["count"]
    );

    let (code, out, _) = rewall(&trial.name, &["status"]);
    assert_eq!(code, exit::OK, "{out}");
    assert!(out.contains("servicio de ReWALL"), "{out}");
    let exe = std::env::current_exe().expect("este ejecutable");
    for args in [
        &["why", exe.to_str().expect("Unicode")][..],
        &["why", "--last", &own],
    ] {
        let (code, out, err) = rewall(&trial.name, args);
        assert_eq!(code, exit::OK, "{args:?}: {err}");
        assert!(out.to_lowercase().contains(&own), "{args:?}: {out}");
        assert!(out.contains("servicio"), "{args:?}: {out}");
    }

    drop(block);
    trial.service().stop(PLENTY).expect("se para");
    let mut notices = Vec::new();
    loop {
        let said = listening.says();
        if said == json!("fin") {
            break;
        }
        notices.push(serde_json::from_value::<Notice>(said).expect("aviso"));
    }
    let shown = notices
        .iter()
        .filter(|notice| match notice {
            Notice::Block(entry) => {
                let value = serde_json::to_value(&entry.diagnosis).expect("JSON");
                is_mine(&value)
            }
            Notice::Many { blocks, .. } => blocks.iter().any(|block| {
                let path = block.program.nt_path.as_deref();
                path.is_some_and(|path| path.to_lowercase().ends_with(&own))
            }),
            Notice::Update(_) => false,
        })
        .count();
    assert_eq!(shown, 1, "{notices:?}");
    gone(&trial);
}

/// R30: solo la interfaz instalada cambia algo, ni siquiera un administrador con otro programa.
#[test]
fn silenciar_desde_otro_programa_falla() {
    require_admin();
    let trial = serving();
    let other = Client::launch("silencia", &trial.name, "");
    assert_eq!(other.says(), json!(true), "sin administrador, rechazado");
    let elevated = mute(&trial.name);
    assert_eq!(elevated, Response::Refused(Refusal::NotAllowed));
    println!(
        "NO PROBADO: dos usuarios distintos a la vez contra el servicio (haría falta crear otra cuenta \
         en este PC); se prueba con un transporte falso en rewall-service::server"
    );
    gone(&trial);
}

/// P1 y prompt 26: si la carpeta del historial la creó antes un usuario, `status` lo dice, también sin
/// administrador.
#[test]
fn status_dice_que_el_historial_no_se_guarda_y_por_que() {
    require_admin();
    let trial = Trial::new();
    let data = trial.data.clone();
    let powershell = std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot"))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = format!("New-Item -ItemType Directory -Path '{}'", data.display());
    let (process, _output) = Unelevated::spawn(
        &powershell,
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    )
    .expect("se lanza");
    assert_eq!(process.wait(PLENTY), Some(0), "el usuario crea la carpeta");
    trial.install().expect("se instala igual");
    wait_until("que atienda el pipe", || connect(&trial.name).is_ok());

    let (code, out, err) = rewall(&trial.name, &["status"]);
    assert_eq!(code, exit::OK, "{err}");
    let flat = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let why = FolderProblem::ForeignOwner.text(Lang::Es);
    assert!(flat(&out).contains(&flat(&why)), "{out}");

    assert!(trial.uninstall().expect("se quita"));
    // Era del usuario: no se toca al desinstalar, y la quita el test.
    std::fs::remove_dir(&data).expect("se borra");
    trial.assert_nothing_left();
}
