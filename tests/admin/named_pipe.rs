//! El named pipe como en la realidad: el servidor elevado, igual que el servicio, y los clientes, sin
//! administrador (`PLANS.md`, "Named pipe (fase 2)", R30 y CA9).
//!
//! - El servidor ([`Server`]) es este proceso y atiende como lo hará el servicio: un hilo por conexión, el
//!   saludo y peticiones hasta que el cliente se va o se le acaba el tiempo.
//! - Un cliente es este mismo ejecutable, que solo hace [`cliente_en_otro_proceso`]. Para los cambios se
//!   copia a una carpeta de `%ProgramFiles%` ([`Install`]), como la de una instalación.
//! - El otro usuario es SYSTEM, con una tarea programada que se borra al acabar ([`AsSystem`]). Dos
//!   personas a la vez, una sesión desconectada y Escritorio remoto no se prueban aquí.
//!
//! Los nombres empiezan por `ReWALL-test` y `run-admin-tests.ps1` comprueba que no queda nada: ni
//! procesos, ni pipes, ni carpetas, ni tareas.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::fs::{OpenOptionsExt, symlink_file};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rewall_ipc::{
    ChangeRequest, IpcError, ProgramPath, QueryRequest, Refusal, Request, Response, client, server,
};
use rewall_sys::pipe::test_support::{create_instance, open, owner_and_dacl};
use rewall_sys::pipe::{
    ConnectError, Connection, Endpoint, Installation, MAX_CLIENTS_PER_USER, MESSAGE_LIMIT, NotUi,
    PipeClient, PipeServer, ServerError, Stopper, TestServer, UI_PROGRAM,
};
use rewall_sys::test_support::unelevated::{Unelevated, impersonating};

use crate::{TempDir, require_admin};

/// De sobra para lo que tiene que pasar.
const PLENTY: Duration = Duration::from_secs(20);

/// Lo más que tarda en parar un servidor con clientes que no contestan. Es menos que lo que se le da a
/// cada uno ([`MESSAGE_LIMIT`]): quien los corta es la parada, y no su tiempo.
const STOP_LIMIT: Duration = Duration::from_secs(2);

/// Lo que espera una persona delante de la ventana a que el servicio la atienda.
const PATIENCE: Duration = Duration::from_secs(1);

/// Las consultas que hace seguidas otro usuario con el pipe inundado.
const QUERIES: usize = 20;

/// Lo que vive un cliente si nadie lo termina: así no queda ninguno aunque el test se caiga.
const CLIENT_LIFE: Duration = Duration::from_secs(90);

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";

/// `ERROR_ACCESS_DENIED` y `ERROR_PIPE_BUSY`.
const ACCESS_DENIED: i32 = 5;
const PIPE_BUSY: i32 = 231;

// --- El servidor ---

/// Lo que hizo un cliente, visto por el servidor, cuando ya se ha ido.
#[derive(Debug)]
struct Seen {
    pid: u32,
    user: String,
    session: u32,
    elevated: bool,
    administrator: bool,
    program: PathBuf,
    /// Consultas contestadas.
    queries: usize,
    /// Lo que se decidió de cada cambio que pidió.
    changes: Vec<Result<(), NotUi>>,
    /// Cómo acabó: `Ok`, si se fue él entre dos mensajes.
    end: Result<(), IpcError>,
}

/// Las conexiones de cada usuario: las de ahora y las más que ha tenido a la vez.
type Load = Arc<Mutex<HashMap<String, (usize, usize)>>>;

struct Server {
    name: String,
    endpoint: Endpoint,
    stopper: Stopper,
    seen: Receiver<Seen>,
    load: Load,
    accepting: Option<JoinHandle<()>>,
}

impl Server {
    fn start(tag: &str, installation: Option<Installation>) -> Self {
        let (name, endpoint) = own_endpoint(tag);
        let mut pipe = PipeServer::new(&endpoint).expect("se crea el pipe");
        let stopper = pipe.stopper();
        let (sender, seen) = mpsc::channel();
        let load = Load::default();
        let shared = Arc::clone(&load);
        let installation = Arc::new(installation);
        let accepting = thread::spawn(move || {
            let mut serving: Vec<JoinHandle<()>> = Vec::new();
            while let Some(connection) = pipe.accept().expect("espera a un cliente") {
                let (sender, load) = (sender.clone(), Arc::clone(&shared));
                let installation = Arc::clone(&installation);
                serving.retain(|thread| !thread.is_finished());
                // Antes de aceptar al siguiente: así no se cuenta de menos.
                let user = connection.peer().user_sid().to_owned();
                enter(&load, &user);
                serving.push(thread::spawn(move || {
                    let seen = serve(connection, installation.as_ref().as_ref(), || {
                        leave(&load, &user);
                    });
                    let _ = sender.send(seen);
                }));
            }
            for thread in serving {
                thread
                    .join()
                    .expect("atender a un cliente no entra en pánico");
            }
        });
        Self {
            name,
            endpoint,
            stopper,
            seen,
            load,
            accepting: Some(accepting),
        }
    }

    /// El primer cliente que cumpla `wanted`, cuando se haya ido.
    fn seen(&self, what: &str, wanted: impl Fn(&Seen) -> bool) -> Seen {
        let deadline = Instant::now() + PLENTY;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let seen = self.seen.recv_timeout(left);
            let seen = seen.unwrap_or_else(|_| panic!("el servidor no ha visto a {what}"));
            if wanted(&seen) {
                return seen;
            }
        }
    }

    fn seen_pid(&self, pid: u32) -> Seen {
        self.seen("ese proceso", |seen| seen.pid == pid)
    }

    /// Las más que ha tenido a la vez un usuario.
    fn peak(&self, user: &str) -> usize {
        let load = self.load.lock().expect("sin pánicos");
        load.get(user).map_or(0, |(_, peak)| *peak)
    }

    /// Lo para y comprueba que termina enseguida, esté quien esté conectado, sin que nada haya entrado en
    /// pánico y dejando libre el nombre.
    fn stop(mut self) {
        let accepting = self.accepting.take().expect("sigue en marcha");
        let started = Instant::now();
        self.stopper.stop();
        while !accepting.is_finished() {
            assert!(started.elapsed() < STOP_LIMIT, "el servidor no para");
            thread::sleep(Duration::from_millis(5));
        }
        accepting.join().expect("el servidor no entra en pánico");
        PipeServer::new(&self.endpoint).expect("el nombre queda libre");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stopper.stop();
    }
}

fn enter(load: &Load, user: &str) {
    let mut load = load.lock().expect("sin pánicos");
    let (now, peak) = load.entry(user.to_owned()).or_default();
    *now += 1;
    *peak = (*peak).max(*now);
}

fn leave(load: &Load, user: &str) {
    let mut load = load.lock().expect("sin pánicos");
    load.get_mut(user).expect("ha entrado").0 -= 1;
}

/// Atiende a un cliente hasta que se va, falla o se queda sin tiempo. `before_leaving` se llama justo antes
/// de soltar su conexión.
fn serve(
    mut connection: Connection,
    installation: Option<&Installation>,
    before_leaving: impl FnOnce(),
) -> Seen {
    let peer = connection.peer();
    let mut seen = Seen {
        pid: peer.pid(),
        user: peer.user_sid().to_owned(),
        session: peer.session(),
        elevated: peer.is_elevated(),
        administrator: peer.is_administrator(),
        program: peer.program().to_path_buf(),
        queries: 0,
        changes: Vec::new(),
        end: Ok(()),
    };
    seen.end = answer_all(&mut connection, installation, &mut seen);
    before_leaving();
    seen
}

fn answer_all(
    connection: &mut Connection,
    installation: Option<&Installation>,
    seen: &mut Seen,
) -> Result<(), IpcError> {
    server::handshake(&mut connection.within(MESSAGE_LIMIT))?;
    while let Some(request) = server::read_request(&mut connection.within(MESSAGE_LIMIT))? {
        let response = match request {
            Request::Query(_) => {
                seen.queries += 1;
                Response::Subscribed
            }
            Request::Change(change) => {
                let installation = installation.expect("este test no espera cambios");
                let verdict = connection.peer().verify_ui(installation).map(|ui| {
                    assert_eq!(change.authorize(&ui), mute());
                });
                let allowed = verdict.is_ok();
                seen.changes.push(verdict);
                if allowed {
                    Response::Done
                } else {
                    Response::Refused(Refusal::NotAllowed)
                }
            }
        };
        server::send_response(&mut connection.within(MESSAGE_LIMIT), &response)?;
    }
    Ok(())
}

/// Un pipe cuyo servidor es este proceso, con un nombre que no usa ningún otro test.
fn own_endpoint(tag: &str) -> (String, Endpoint) {
    let name = format!("ReWALL-test-{tag}-{}", std::process::id());
    let endpoint = Endpoint::for_tests(&name, TestServer::Elevated(std::process::id()));
    (name, endpoint)
}

fn mute() -> ChangeRequest {
    ChangeRequest::Mute {
        program: ProgramPath::new(r"C:\juego\juego.exe").expect("es una ruta"),
    }
}

/// El SID de este usuario, según Windows y no según ReWALL.
fn whoami() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("se ejecuta whoami");
    let text = String::from_utf8_lossy(&output.stdout);
    let sid = text.trim().trim_end_matches('"').rsplit('"').next();
    sid.expect("whoami da el SID").to_owned()
}

// --- Los clientes ---

/// Lo que hace un cliente en otro proceso, y el pipe al que va.
const ORDER: &str = "cliente:";

/// Un cliente sin administrador.
struct Client {
    process: Unelevated,
    said: Receiver<String>,
}

impl Client {
    fn launch(program: &Path, order: &str, name: &str) -> Self {
        let order = format!("{ORDER}{order}:{name}:{}", std::process::id());
        let (process, output) =
            Unelevated::spawn(program, &arguments(&order)).expect("arranca el cliente");
        let (sender, said) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                let _ = sender.send(line);
            }
        });
        Self { process, said }
    }

    /// Lo siguiente que dice con [`say`]. Si termina sin decir nada, el test falla con lo que escribió.
    fn says(&self) -> String {
        let deadline = Instant::now() + PLENTY;
        let mut all = String::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.said.recv_timeout(left) {
                Ok(line) => match line.strip_prefix(ORDER) {
                    Some(said) => return said.to_owned(),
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

fn arguments(order: &str) -> [&str; 4] {
    let test = "named_pipe::cliente_en_otro_proceso";
    ["--exact", test, "--nocapture", order]
}

/// Lo que un cliente le cuenta al test, en una línea suya: antes puede haber algo de `cargo test`.
fn say(what: &str) {
    println!("\n{ORDER}{what}");
}

/// No es un test: es lo que hace este ejecutable cuando otro test lo lanza con [`ORDER`]. Es el único que no
/// exige administrador si se le lanza así, porque su gracia es no tenerlo.
#[test]
fn cliente_en_otro_proceso() {
    let Some(order) = std::env::args().find_map(|arg| Some(arg.strip_prefix(ORDER)?.to_owned()))
    else {
        return require_admin();
    };
    thread::spawn(|| {
        thread::sleep(CLIENT_LIFE);
        std::process::exit(3);
    });
    let mut parts = order.split(':');
    let mut part = || parts.next().expect("orden, nombre y proceso");
    let (what, name, pid) = (part(), part(), part());
    let server = TestServer::Elevated(pid.parse().expect("un número"));
    let endpoint = Endpoint::for_tests(name, server);
    match what {
        "consulta" => say(&query(&endpoint)),
        "consulta-varias" => {
            for _ in 0..QUERIES {
                assert_eq!(query_within(&endpoint, PATIENCE), "Subscribed");
            }
        }
        "cambio" => say(&change(&endpoint, || ())),
        "cambio-espera" => say(&change(&endpoint, || {
            say("conectado");
            wait_for_file(&go_ahead(name));
        })),
        "instancia" => say(&created(&create_instance(&endpoint, None).map(drop))),
        "red" => say(&created(&open_from_network(name).map(drop))),
        "falso" => {
            let _pipe = create_instance(&endpoint, Some("D:(A;;GA;;;WD)")).expect("se crea");
            say("creado");
            wait_to_be_killed();
        }
        "inunda" => flood(name),
        "calla" => {
            let _silent: Vec<_> = (0..MAX_CLIENTS_PER_USER)
                .map(|_| open(&endpoint).expect("conecta"))
                .collect();
            say("callado");
            wait_to_be_killed();
        }
        "corta" => {
            let mut client = PipeClient::connect(&endpoint, PLENTY).expect("conecta");
            client::handshake(&mut client.within(PLENTY)).expect("misma versión");
            let half = [100, 0, 0, 0, b'{'];
            client.within(PLENTY).write_all(&half).expect("sale");
            say("a medias");
            wait_to_be_killed();
        }
        other => panic!("orden desconocida: {other}"),
    }
}

/// Hace una consulta y dice qué ha contestado el servidor, o por qué no ha podido ser.
fn query(endpoint: &Endpoint) -> String {
    query_within(endpoint, PLENTY)
}

/// Igual, con `limit` para conectar.
fn query_within(endpoint: &Endpoint, limit: Duration) -> String {
    exchange(endpoint, limit, |client| {
        client::send_query(&mut client.within(PLENTY), &QueryRequest::Subscribe)
    })
}

/// Pide un cambio, igual. `before` se llama ya conectado.
fn change(endpoint: &Endpoint, before: impl FnOnce()) -> String {
    exchange(endpoint, PLENTY, |client| {
        before();
        client::send_change(&mut client.within(PLENTY), &mute())
    })
}

fn exchange(
    endpoint: &Endpoint,
    limit: Duration,
    send: impl FnOnce(&mut PipeClient) -> Result<(), IpcError>,
) -> String {
    let mut client = match PipeClient::connect(endpoint, limit) {
        Ok(client) => client,
        Err(error) => return format!("{error:?}"),
    };
    let answer = client::handshake(&mut client.within(PLENTY))
        .and_then(|()| send(&mut client))
        .and_then(|()| client::read_response(&mut client.within(PLENTY)));
    match answer {
        Ok(response) => format!("{response:?}"),
        Err(error) => format!("{error:?}"),
    }
}

fn created(result: &std::io::Result<()>) -> String {
    match result {
        Ok(()) => "creado".to_owned(),
        Err(error) => format!("error {}", error.raw_os_error().unwrap_or(0)),
    }
}

/// Abre el pipe de este mismo PC como lo haría otro equipo: por la red.
fn open_from_network(name: &str) -> std::io::Result<File> {
    read_write(&format!(r"\\localhost\pipe\{name}"))
}

fn read_write(path: &str) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}

fn wait_to_be_killed() -> ! {
    loop {
        thread::sleep(CLIENT_LIFE);
    }
}

/// El archivo que le dice al cliente de `cambio-espera` que siga.
fn go_ahead(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{name}.sigue"))
}

fn wait_for_file(path: &Path) {
    let deadline = Instant::now() + PLENTY;
    while !path.exists() {
        assert!(Instant::now() < deadline, "nadie ha dicho que siga");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Conecta sin parar desde varios hilos. Unos se quedan callados con todas las conexiones que les dan; los
/// otros mandan de todo menos mensajes que valgan.
fn flood(name: &str) -> ! {
    let path = format!(r"\\.\pipe\{name}");
    let junk: Vec<u8> = (0..=255).cycle().take(4096).collect();
    let messages: [&[u8]; 5] = [
        &u32::MAX.to_le_bytes(),
        &[0, 0, 0, 0],
        &[10, 0, 0, 0, b'{'],
        b"\x0a\x00\x00\x00no es JSON",
        &junk,
    ];
    let connections = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..MAX_CLIENTS_PER_USER {
            scope.spawn(|| {
                loop {
                    match read_write(&path) {
                        // Hasta que el servidor la corte.
                        Ok(mut silent) => drop(silent.read(&mut [0])),
                        Err(_) => thread::yield_now(),
                    }
                }
            });
        }
        for _ in 0..4 {
            scope.spawn(|| {
                for message in messages.iter().cycle() {
                    let Ok(mut pipe) = read_write(&path) else {
                        thread::yield_now();
                        continue;
                    };
                    let _ = pipe.write_all(message);
                    if connections.fetch_add(1, Ordering::Relaxed) == 500 {
                        say("inundado");
                    }
                }
            });
        }
    });
    unreachable!("inunda hasta que lo terminan")
}

// --- La instalación y el otro usuario ---

fn own_exe() -> PathBuf {
    std::env::current_exe().expect("este ejecutable")
}

/// Una instalación de prueba en `%ProgramFiles%`, donde solo escriben los administradores, con este
/// ejecutable como `rewall-ui.exe`. Se borra al soltarla.
struct Install {
    folder: PathBuf,
}

impl Install {
    fn new() -> Self {
        let programs = PathBuf::from(std::env::var_os("ProgramFiles").expect("ProgramFiles"));
        let folder = programs.join(format!("ReWALL-test-{}", std::process::id()));
        // `create_dir` y no `create_dir_all`: si ya hay algo ahí, no es nuestro.
        std::fs::create_dir(&folder).expect("se crea la carpeta de instalación");
        let install = Self { folder };
        std::fs::copy(own_exe(), install.ui()).expect("se copia la interfaz");
        install
    }

    fn ui(&self) -> PathBuf {
        self.folder.join(UI_PROGRAM)
    }

    fn read(&self) -> Installation {
        Installation::for_tests(&self.folder).expect("se lee la instalación")
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        // Windows tarda un poco en soltar el ejecutable de un proceso que acaba de terminar.
        let deadline = Instant::now() + PLENTY;
        while std::fs::remove_dir_all(&self.folder).is_err() && self.folder.exists() {
            if Instant::now() >= deadline {
                eprintln!("no se ha podido borrar la carpeta de instalación de prueba");
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Un cliente que se ejecuta como SYSTEM, en la sesión de los servicios. Solo con el programa de
/// [`Install`], que un usuario no puede cambiar por otro.
struct AsSystem {
    task: String,
}

impl AsSystem {
    fn launch(install: &Install, order: &str, server: &Server) -> Self {
        let order = format!("{ORDER}{order}:{}:{}", server.name, std::process::id());
        let program = install.ui();
        let command = format!("\"{}\" {}", program.display(), arguments(&order).join(" "));
        let task = server.name.clone();
        let created = [
            "/create", "/f", "/tn", &task, "/ru", "SYSTEM", "/sc", "once", "/st", "00:00", "/tr",
            &command,
        ];
        assert!(schtasks(&created), "no se crea la tarea");
        let launched = Self { task };
        assert!(schtasks(&["/run", "/tn", &launched.task]), "no arranca");
        launched
    }
}

impl Drop for AsSystem {
    fn drop(&mut self) {
        schtasks(&["/end", "/tn", &self.task]);
        schtasks(&["/delete", "/f", "/tn", &self.task]);
    }
}

fn schtasks(args: &[&str]) -> bool {
    Command::new("schtasks")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("se ejecuta schtasks")
        .success()
}

// --- La ACL y los usuarios normales ---

/// «SYSTEM y Administradores, control total; usuarios interactivos, lectura y escritura (`0x12019b`); nada
/// para la red», y de Administradores, que es lo que mira el cliente.
#[test]
fn la_acl_del_pipe_es_la_del_plan() {
    require_admin();
    let server = Server::start("acl", None);
    let pipe = open(&server.endpoint).expect("se abre");
    let (owner, dacl) = owner_and_dacl(&pipe).expect("se lee");
    assert_eq!(owner, ADMINISTRATORS);
    assert_eq!(
        dacl,
        "D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)"
    );
    server.stop();
}

#[test]
fn un_cliente_sin_elevar_consulta_pero_no_crea_instancias() {
    require_admin();
    let server = Server::start("consulta", None);
    let asking = Client::launch(&own_exe(), "consulta", &server.name);
    assert_eq!(asking.says(), "Subscribed");
    let seen = server.seen_pid(asking.process.id());
    assert!(
        !seen.elevated,
        "el cliente de este test no lleva administrador"
    );
    // Ni es administrador, aunque su usuario lo sea: sin elevar, el grupo solo sirve para denegar (D19).
    assert!(!seen.administrator);
    assert_eq!(seen.user, whoami());
    assert_ne!(seen.session, 0);
    assert_eq!(
        (seen.queries, seen.end.is_ok()),
        (1, true),
        "{:?}",
        seen.end
    );

    let creating = Client::launch(&own_exe(), "instancia", &server.name);
    assert_eq!(creating.says(), format!("error {ACCESS_DENIED}"));
    // Un administrador sí tiene permiso: lo que le para es que ya están todas creadas.
    let elevated = create_instance(&server.endpoint, None).map(drop);
    assert_eq!(created(&elevated), format!("error {PIPE_BUSY}"));
    server.stop();
}

#[test]
fn un_cliente_elevado_es_administrador() {
    require_admin();
    let server = Server::start("elevado", None);
    assert_eq!(query(&server.endpoint), "Subscribed");
    let seen = server.seen_pid(std::process::id());
    assert!(seen.elevated && seen.administrator);
    server.stop();
}

/// Lo que es un cliente lo dice también el token de su conexión: si se conecta como un usuario estándar,
/// no es administrador aunque su proceso lo sea (el número de proceso puede ser ya el de otro).
#[test]
fn la_conexion_dice_si_es_administrador() {
    require_admin();
    // Lo mismo que pide el cliente de ReWALL: leer y escribir sin crear instancias, y solo identificarse.
    const CLIENT_ACCESS: u32 = 0x0012_019B;
    const IDENTIFICATION: u32 = 0x0001_0000;
    let (name, endpoint) = own_endpoint("identidad");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    for standard in [false, true] {
        let path = format!(r"\\.\pipe\{name}");
        let client = thread::spawn(move || {
            let open = || {
                OpenOptions::new()
                    .access_mode(CLIENT_ACCESS)
                    .security_qos_flags(IDENTIFICATION)
                    .open(&path)
            };
            let opened = if standard {
                impersonating(open).expect("se suplanta")
            } else {
                open()
            };
            let mut file = opened.expect("conecta");
            file.write_all(b"x").expect("sale");
            file
        });
        let mut connection = server.accept().expect("espera").expect("llega");
        let _client = client.join().expect("conecta");
        connection
            .within(PLENTY)
            .read_exact(&mut [0])
            .expect("llega");
        assert!(connection.peer().is_administrator(), "su proceso lo es");
        connection.authenticate().expect("es el mismo usuario");
        assert_eq!(connection.peer().is_administrator(), !standard);
    }
}

/// Un programa sin administrador crea antes el pipe: ni un cliente elevado se fía de él ni el servicio lo
/// comparte.
#[test]
fn un_servidor_falso_no_engana_a_nadie() {
    require_admin();
    let (name, endpoint) = own_endpoint("falso");
    let fake = Client::launch(&own_exe(), "falso", &name);
    assert_eq!(fake.says(), "creado");
    // El proceso es el que se espera, así que lo que falla es el dueño.
    let expected = Endpoint::for_tests(&name, TestServer::Elevated(fake.process.id()));
    let fooled = PipeClient::connect(&expected, PLENTY).map(drop);
    assert!(
        matches!(fooled, Err(ConnectError::NotTheService)),
        "{fooled:?}"
    );
    let shared = PipeServer::new(&endpoint).map(drop);
    assert!(matches!(shared, Err(ServerError::NameTaken)), "{shared:?}");
}

// --- La red ---

/// Antes se comprueba, con un pipe abierto a todos, que en este PC se llega a un pipe por la red. Si no, el
/// rechazo no probaría nada, y se dice: `run-admin-tests.ps1` enseña los «NO PROBADO».
#[test]
fn desde_la_red_no_se_conecta_nadie() {
    require_admin();
    let (open_name, open_to_all) = own_endpoint("red-abierto");
    let everyone = "D:(A;;GA;;;WD)(A;;GA;;;AN)";
    let _control = create_instance(&open_to_all, Some(everyone)).expect("se crea");
    if let Err(error) = open_from_network(&open_name) {
        println!(
            "\nNO PROBADO: el rechazo de una conexion por la red. En este PC no se llega a ningun pipe \
             por \\\\localhost (error {}; hacen falta los servicios LanmanServer y LanmanWorkstation)",
            error.raw_os_error().unwrap_or(0)
        );
        return;
    }
    let server = Server::start("red", None);
    let denied = format!("error {ACCESS_DENIED}");
    assert_eq!(created(&open_from_network(&server.name).map(drop)), denied);
    let normal = Client::launch(&own_exe(), "red", &server.name);
    assert_eq!(normal.says(), denied);
    // Y sin pasar por la red, se atiende.
    assert_eq!(query(&server.endpoint), "Subscribed");
    server.stop();
}

// --- Quién consigue un cambio ---

const DONE: &str = "Done";
const REFUSED: &str = "Refused(NotAllowed)";

/// Lanza `program`, que pide un cambio: lo que se le contesta y lo que decidió el servidor.
fn ask_change(server: &Server, program: &Path) -> (String, Result<(), NotUi>) {
    let client = Client::launch(program, "cambio", &server.name);
    let answer = client.says();
    let mut seen = server.seen_pid(client.process.id());
    assert!(!seen.elevated);
    assert_eq!(seen.changes.len(), 1, "{:?}", seen.end);
    (answer, seen.changes.remove(0))
}

fn refused() -> (String, Result<(), NotUi>) {
    (REFUSED.to_owned(), Err(NotUi::OtherProgram))
}

#[test]
fn solo_la_interfaz_instalada_consigue_un_cambio() {
    require_admin();
    let install = Install::new();
    let elsewhere = TempDir::new("pipe-cambio");
    let server = Server::start("cambio", Some(install.read()));

    let allowed = ask_change(&server, &install.ui());
    assert_eq!(allowed, (DONE.to_owned(), Ok(())));

    // Otro programa, también desde la carpeta de instalación.
    assert_eq!(ask_change(&server, &own_exe()), refused());
    let neighbour = install.folder.join("rewall.exe");
    std::fs::copy(own_exe(), &neighbour).expect("se copia");
    assert_eq!(ask_change(&server, &neighbour), refused());

    // Una copia, con su mismo nombre.
    let copy = elsewhere.path().join(UI_PROGRAM);
    std::fs::copy(install.ui(), &copy).expect("se copia");
    assert_eq!(ask_change(&server, &copy), refused());
    std::fs::remove_file(&copy).expect("se borra");

    // Un enlace duro: el mismo archivo, en una carpeta donde escribe el usuario.
    std::fs::hard_link(install.ui(), &copy).expect("se enlaza");
    assert_eq!(ask_change(&server, &copy), refused());

    // Un administrador tampoco, si no es la interfaz.
    assert_eq!(change(&server.endpoint, || ()), REFUSED);
    let elevated = server.seen_pid(std::process::id());
    assert!(elevated.elevated);
    assert_eq!(elevated.changes, [Err(NotUi::OtherProgram)]);
    server.stop();
}

/// Con el programa ya conectado, se pone en su sitio un enlace simbólico a la interfaz: la ruta desde la que
/// arrancó pasa a llevar a la de verdad.
#[test]
fn un_programa_que_se_cambia_por_un_enlace_a_la_interfaz_no_consigue_un_cambio() {
    require_admin();
    let install = Install::new();
    let elsewhere = TempDir::new("pipe-enlace");
    let server = Server::start("enlace", Some(install.read()));
    let fake = elsewhere.path().join(UI_PROGRAM);
    std::fs::copy(own_exe(), &fake).expect("se copia");
    let client = Client::launch(&fake, "cambio-espera", &server.name);
    assert_eq!(client.says(), "conectado");
    std::fs::rename(&fake, elsewhere.path().join("apartado.exe")).expect("se aparta");
    symlink_file(install.ui(), &fake).expect("se enlaza");
    let go = go_ahead(&server.name);
    std::fs::write(&go, "").expect("se le dice que siga");
    let answer = client.says();
    std::fs::remove_file(&go).expect("se borra");
    let seen = server.seen_pid(client.process.id());
    assert_eq!(
        (answer, seen.changes),
        (REFUSED.to_owned(), vec![Err(NotUi::OtherProgram)])
    );
    server.stop();
}

/// Lanzada por un enlace simbólico, la interfaz instalada **es** la interfaz: Windows da su ruta de verdad.
#[test]
fn la_interfaz_instalada_lanzada_por_un_enlace_es_ella() {
    require_admin();
    let install = Install::new();
    let elsewhere = TempDir::new("pipe-lanzada");
    let server = Server::start("lanzada", Some(install.read()));
    let link = elsewhere.path().join("enlace.exe");
    symlink_file(install.ui(), &link).expect("se enlaza");
    let client = Client::launch(&link, "cambio", &server.name);
    assert_eq!(client.says(), DONE);
    let seen = server.seen_pid(client.process.id());
    assert_eq!(seen.program, install.ui());
    server.stop();
}

/// «La sesión del cliente debe ser la activa»: ni SYSTEM, ejecutando la interfaz instalada, vale desde la de
/// los servicios.
#[test]
fn desde_la_sesion_de_los_servicios_no_se_consigue_un_cambio() {
    require_admin();
    let install = Install::new();
    let server = Server::start("sesion", Some(install.read()));
    let _client = AsSystem::launch(&install, "cambio", &server);
    let seen = server.seen("SYSTEM", |seen| seen.user == SYSTEM);
    assert_eq!(seen.session, 0);
    assert_eq!(seen.program, install.ui());
    assert_eq!(seen.changes, [Err(NotUi::SessionNotActive)]);
    server.stop();
}

// --- Clientes que no se portan bien ---

/// Mientras un usuario inunda el pipe, no pasa de sus conexiones y a otro se le atiende sin que espere más de
/// [`PATIENCE`]. Después, a él también.
#[test]
fn quien_inunda_no_tumba_al_servidor_ni_deja_fuera_a_otro_usuario() {
    require_admin();
    let install = Install::new();
    let server = Server::start("inunda", None);
    let flooding = Client::launch(&own_exe(), "inunda", &server.name);
    assert_eq!(flooding.says(), "inundado");
    let user = whoami();
    let deadline = Instant::now() + PLENTY;
    while server.peak(&user) < MAX_CLIENTS_PER_USER {
        assert!(Instant::now() < deadline, "no llena sus conexiones");
        thread::sleep(Duration::from_millis(5));
    }
    let _other = AsSystem::launch(&install, "consulta-varias", &server);
    let mut started = None;
    for n in 1..=QUERIES {
        let what = format!("SYSTEM en su consulta {n} de {QUERIES}");
        let served = server.seen(&what, |seen| seen.user == SYSTEM);
        started.get_or_insert_with(Instant::now);
        assert_eq!(
            (served.queries, served.end.is_ok()),
            (1, true),
            "{:?}",
            served.end
        );
    }
    println!(
        "con el pipe inundado, las consultas 2 a {QUERIES} de otro usuario tardan {:?}",
        started.map(|started| started.elapsed()).unwrap_or_default()
    );
    assert!(
        flooding.process.wait(Duration::ZERO).is_none(),
        "sigue inundando"
    );

    flooding.process.kill();
    served_again(&server);
    assert_eq!(server.peak(&user), MAX_CLIENTS_PER_USER);
    server.stop();
}

/// Con todas las conexiones de un usuario calladas, vuelve a haber sitio cuando se les acaba el tiempo.
#[test]
fn quien_calla_solo_ocupa_su_sitio_un_rato() {
    require_admin();
    let server = Server::start("calla", None);
    let silent = Client::launch(&own_exe(), "calla", &server.name);
    assert_eq!(silent.says(), "callado");
    let pid = silent.process.id();
    for _ in 0..MAX_CLIENTS_PER_USER {
        let end = server.seen_pid(pid).end;
        assert!(
            matches!(&end, Err(IpcError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut),
            "{end:?}"
        );
    }
    assert_eq!(query(&server.endpoint), "Subscribed");
    server.stop();
}

/// Y si hay que parar mientras tanto, no se les espera.
#[test]
fn parar_no_espera_a_quien_calla_ni_a_quien_inunda() {
    require_admin();
    for order in ["calla", "inunda"] {
        let server = Server::start(&format!("para-{order}"), None);
        let client = Client::launch(&own_exe(), order, &server.name);
        client.says();
        server.stop();
    }
}

/// El proceso del cliente cae en medio de un mensaje.
#[test]
fn quien_se_corta_a_medias_no_tumba_al_servidor() {
    require_admin();
    let server = Server::start("corta", None);
    for _ in 0..3 {
        let client = Client::launch(&own_exe(), "corta", &server.name);
        assert_eq!(client.says(), "a medias");
        client.process.kill();
        let end = server.seen_pid(client.process.id()).end;
        assert!(matches!(end, Err(IpcError::Truncated)), "{end:?}");
    }
    assert_eq!(query(&server.endpoint), "Subscribed");
    server.stop();
}

/// Espera a que se atienda otra vez a este usuario, que tenía todas sus conexiones ocupadas.
fn served_again(server: &Server) {
    let deadline = Instant::now() + PLENTY;
    loop {
        let answer = query(&server.endpoint);
        if answer == "Subscribed" {
            return;
        }
        assert!(Instant::now() < deadline, "{answer}");
    }
}
