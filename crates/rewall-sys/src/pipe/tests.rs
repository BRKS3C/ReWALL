//! El pipe sin administrador: el servidor es este proceso, con un nombre de los tests. Salen de
//! `PLANS.md` ("Named pipe (fase 2)", R30 y CA9). Lo que necesita un servidor elevado, el servicio de
//! verdad o la red está en `tests/admin/`.
//!
//! El cliente es otro hilo o, para los que comprueban qué programa es, este mismo ejecutable copiado
//! con otro nombre, que solo ejecuta [`cliente_en_otro_proceso`].

use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use rewall_ipc::{
    ChangeRequest, IpcError, MAX_REQUEST_BYTES, ProgramPath, QueryRequest, Refusal, Request,
    Response, client, server,
};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    GetTokenInformation, RevertToSelf, SECURITY_IMPERSONATION_LEVEL, SecurityIdentification,
    TOKEN_QUERY, TokenImpersonationLevel,
};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows::core::HSTRING;

use super::security::CLIENT_ACCESS;
use super::test_support::{create_instance, open, owner_and_dacl};
use super::*;
use crate::files::tests::TempTree;
use crate::handle::raw;
use crate::token::is_elevated;

/// De sobra para un mensaje en el mismo PC, también con el equipo cargado.
const PLENTY: Duration = Duration::from_secs(20);
/// Para lo que tiene que agotar su tiempo.
const SHORT: Duration = Duration::from_millis(300);

/// El nombre de un pipe que no usa ningún otro test ni otra ejecución.
fn name(tag: &str) -> String {
    format!("ReWALL-test-{tag}-{}", std::process::id())
}

/// Un pipe cuyo servidor es este proceso.
fn endpoint(tag: &str) -> Endpoint {
    Endpoint::for_tests(&name(tag), TestServer::ThisUser(std::process::id()))
}

/// El mismo pipe que crearía el servicio, con su ACL, sin el permiso de más de los otros tests.
fn endpoint_like_service(tag: &str) -> Endpoint {
    assert!(
        !is_elevated(),
        "estos tests se pasan sin administrador: con él, la ACL no se nota"
    );
    Endpoint::for_tests(&name(tag), TestServer::Elevated(std::process::id()))
}

fn connect(endpoint: &Endpoint) -> PipeClient {
    PipeClient::connect(endpoint, PLENTY).expect("conecta")
}

/// Si no llega ninguno en [`PLENTY`], para el servidor y falla, en vez de colgar los tests.
fn accept(server: &mut PipeServer) -> Connection {
    let stopper = server.stopper();
    let (arrived, arrival) = mpsc::channel::<()>();
    let watchdog = thread::spawn(move || {
        if arrival.recv_timeout(PLENTY) == Err(mpsc::RecvTimeoutError::Timeout) {
            stopper.stop();
        }
    });
    let connection = server.accept().expect("espera a un cliente");
    drop(arrived);
    watchdog.join().expect("termina");
    connection.expect("no ha llegado ningún cliente")
}

/// Un cliente y su conexión, sin haberse dicho nada. Conecta desde otro hilo, como si fuera otro
/// proceso: el sitio que deja un cliente no vuelve a estar libre hasta la siguiente llamada a `accept`.
fn pair(server: &mut PipeServer, endpoint: &Endpoint) -> (PipeClient, Connection) {
    let endpoint = endpoint.clone();
    let connecting = thread::spawn(move || connect(&endpoint));
    let connection = accept(server);
    (connecting.join().expect("conecta"), connection)
}

/// Falla si `what` tarda [`PLENTY`] o más, en vez de colgar los tests.
fn in_time<T: Send + 'static>(what: &str, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || sender.send(work()));
    receiver
        .recv_timeout(PLENTY)
        .unwrap_or_else(|error| panic!("{what}: {error}"))
}

fn mute() -> ChangeRequest {
    ChangeRequest::Mute {
        program: ProgramPath::new(r"C:\juego\juego.exe").expect("es una ruta"),
    }
}

// --- Quién es, según la propia conexión ---

#[test]
fn el_token_de_la_conexion_confirma_quien_es() {
    let endpoint = endpoint("identidad");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (mut client, mut connection) = pair(&mut server, &endpoint);
    client.within(PLENTY).write_all(b"x").expect("sale");
    connection
        .within(PLENTY)
        .read_exact(&mut [0])
        .expect("llega");
    let user = connection.peer().user_sid().to_owned();
    connection.authenticate().expect("es quien dice su proceso");
    assert_eq!(connection.peer().user_sid(), user);
    assert_eq!(connection.peer().is_administrator(), is_elevated());
    let mut token = HANDLE::default();
    // SAFETY: la salida es válida; sin suplantar a nadie, falla y no escribe nada.
    let left = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
    assert!(
        left.is_err(),
        "el hilo se ha quedado suplantando al cliente"
    );
}

/// El número de proceso de un cliente puede ser ya el de otro. Si el token de su conexión no dice quién
/// es, no se le da por identificado.
#[test]
fn un_cliente_que_no_deja_saber_quien_es_se_rechaza() {
    let endpoint = endpoint("anonimo");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let path = format!(r"\\.\pipe\{}", name("anonimo"));
    let connecting = thread::spawn(move || {
        let mut file = OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            // Con `SECURITY_SQOS_PRESENT`, que pone la biblioteca: anónimo.
            .security_qos_flags(0)
            .open(path)
            .expect("conecta");
        file.write_all(b"x").expect("sale");
        file
    });
    let mut connection = accept(&mut server);
    let _client = connecting.join().expect("conecta");
    connection
        .within(PLENTY)
        .read_exact(&mut [0])
        .expect("llega");
    connection.authenticate().expect_err("no se sabe quién es");
}

// --- Ida y vuelta ---

#[test]
fn una_consulta_va_y_su_respuesta_vuelve() {
    let endpoint = endpoint("ida");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let asking = thread::spawn(move || {
        let mut client = connect(&endpoint);
        client::handshake(&mut client.within(PLENTY)).expect("misma versión");
        client::send_query(&mut client.within(PLENTY), &QueryRequest::Subscribe).expect("sale");
        client::read_response(&mut client.within(PLENTY)).expect("vuelve")
    });
    let mut connection = accept(&mut server);
    server::handshake(&mut connection.within(PLENTY)).expect("misma versión");
    let request = server::read_request(&mut connection.within(PLENTY)).expect("llega");
    assert!(
        matches!(request, Some(Request::Query(QueryRequest::Subscribe))),
        "{request:?}"
    );
    server::send_response(&mut connection.within(PLENTY), &Response::Subscribed).expect("sale");
    // Sin esperar a que lo lea, desconectar lo perdería.
    connection.finish(PLENTY);
    assert_eq!(asking.join().expect("termina"), Response::Subscribed);
}

/// Más grande que lo que guarda Windows en cada sentido: sale por partes.
#[test]
fn un_mensaje_grande_llega_entero() {
    let endpoint = endpoint("grande");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let sent: Vec<u8> = (0..=250u8).cycle().take(2 * 1024 * 1024).collect();
    let expected = sent.clone();
    let (mut client, mut connection) = pair(&mut server, &endpoint);
    let sending = thread::spawn(move || {
        connection.within(PLENTY).write_all(&sent).expect("sale");
        connection.finish(PLENTY);
    });
    let mut received = vec![0; expected.len()];
    client
        .within(PLENTY)
        .read_exact(&mut received)
        .expect("llega");
    assert!(received == expected, "llega cambiado");
    drop(client);
    sending.join().expect("termina");
}

#[test]
fn se_sabe_quien_es_el_cliente() {
    let endpoint = endpoint("quien");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (_client, connection) = pair(&mut server, &endpoint);
    let peer = connection.peer();
    assert_eq!(peer.pid(), std::process::id());
    let own = std::env::current_exe().expect("este ejecutable");
    assert_eq!(
        peer.program().to_string_lossy().to_lowercase(),
        own.to_string_lossy().to_lowercase()
    );
    assert_eq!(peer.user_sid(), whoami());
    assert_eq!(peer.is_elevated(), is_elevated());
    assert_ne!(peer.session(), 0, "no es un servicio");
}

/// El SID de este usuario, según Windows y no según este crate.
fn whoami() -> String {
    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("se ejecuta whoami");
    let text = String::from_utf8_lossy(&output.stdout);
    let sid = text.trim().trim_end_matches('"').rsplit('"').next();
    sid.expect("whoami da el SID").to_owned()
}

// --- El nombre del pipe ---

#[test]
fn un_segundo_servidor_con_el_mismo_nombre_no_arranca() {
    let endpoint = endpoint("segundo");
    let first = PipeServer::for_tests(&endpoint, 2, 2).expect("se crea");
    let second = PipeServer::for_tests(&endpoint, 2, 2);
    assert!(matches!(second, Err(ServerError::NameTaken)));
    // Al parar el primero, el nombre queda libre.
    drop(first);
    PipeServer::for_tests(&endpoint, 2, 2).expect("ya se puede");
}

/// Otro programa ha creado el pipe antes, con sitio para más instancias y abierto a todos.
#[test]
fn si_el_pipe_ya_es_de_otro_el_servidor_no_se_mete_en_el() {
    let endpoint = endpoint("ocupado");
    let _squatter = create_instance(&endpoint, None).expect("se crea");
    assert!(matches!(
        PipeServer::new(&endpoint),
        Err(ServerError::NameTaken)
    ));
}

/// Todas las conexiones ocupadas y soltadas a la vez, y el nombre sigue siendo del servidor.
#[test]
fn el_nombre_nunca_queda_libre_mientras_el_servidor_vive() {
    let endpoint = endpoint("libre");
    let mut server = PipeServer::for_tests(&endpoint, 2, 2).expect("se crea");
    let first = pair(&mut server, &endpoint);
    let second = pair(&mut server, &endpoint);
    drop((first, second));
    assert!(matches!(
        PipeServer::for_tests(&endpoint, 2, 2),
        Err(ServerError::NameTaken)
    ));
    pair(&mut server, &endpoint);
}

// --- La ACL ---

#[test]
fn la_acl_del_pipe_es_la_del_plan() {
    let endpoint = endpoint_like_service("acl");
    let _server = PipeServer::for_tests(&endpoint, 1, 1).expect("se crea");
    let pipe = open(&endpoint).expect("se abre");
    let (_, dacl) = owner_and_dacl(&pipe).expect("se lee");
    assert_eq!(
        dacl,
        "D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12019b;;;IU)"
    );
}

/// Leer y escribir, sí; crear una instancia, no. Al abrirlo como cliente Windows no mira ese permiso
/// (`FILE_CREATE_PIPE_INSTANCE`): solo cuenta aquí.
#[test]
fn un_usuario_no_puede_crear_instancias_del_pipe() {
    let endpoint = endpoint_like_service("instancia");
    let _server = PipeServer::for_tests(&endpoint, 1, 1).expect("se crea");
    let created = create_instance(&endpoint, None).map_err(|error| error.kind());
    assert_eq!(created.err(), Some(ErrorKind::PermissionDenied));
    open(&endpoint).expect("se abre");
}

// --- Topes y clientes que no se portan bien ---

#[test]
fn con_todas_las_conexiones_ocupadas_el_cliente_espera_su_turno() {
    let endpoint = endpoint("lleno");
    let mut server = PipeServer::for_tests(&endpoint, 2, 2).expect("se crea");
    let first = pair(&mut server, &endpoint);
    let _second = pair(&mut server, &endpoint);
    let full = PipeClient::connect(&endpoint, SHORT);
    assert!(matches!(full, Err(ConnectError::Busy)));
    // Y si alguien se va mientras espera, entra.
    let waiting = thread::spawn(move || connect(&endpoint));
    thread::sleep(SHORT);
    drop(first);
    accept(&mut server);
    waiting.join().expect("conecta");
}

#[test]
fn un_usuario_no_acapara_las_conexiones() {
    let endpoint = endpoint("acapara");
    let mut server = PipeServer::for_tests(&endpoint, 4, 2).expect("se crea");
    let first = pair(&mut server, &endpoint);
    let _second = pair(&mut server, &endpoint);
    // La tercera se corta sin llegar a quien atiende.
    let mut third = connect(&endpoint);
    let accepting = thread::spawn(move || (accept(&mut server).peer().pid(), server));
    let cut = third.within(PLENTY).read(&mut [0]);
    assert!(matches!(cut, Ok(0)), "{cut:?}");
    // Con una menos, vuelve a caber.
    drop(first);
    let _fourth = connect(&endpoint);
    let (pid, _server) = accepting.join().expect("acepta");
    assert_eq!(pid, std::process::id());
}

/// El plazo es del mensaje entero: mandar un byte de vez en cuando no lo alarga.
#[test]
fn un_cliente_que_gotea_se_queda_sin_tiempo() {
    let endpoint = endpoint("gotea");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (mut client, mut connection) = pair(&mut server, &endpoint);
    let dripping = thread::spawn(move || {
        // Un mensaje de 100 bytes que tardaría 2 segundos.
        let _ = client.within(PLENTY).write_all(&100u32.to_le_bytes());
        for _ in 0..100 {
            if client.within(PLENTY).write_all(b" ").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    let started = Instant::now();
    let read = server::read_request(&mut connection.within(SHORT));
    let elapsed = started.elapsed();
    assert!(is_io(&read, ErrorKind::TimedOut), "{read:?}");
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    drop(connection);
    dripping.join().expect("termina");
}

fn is_io<T>(result: &Result<T, IpcError>, kind: ErrorKind) -> bool {
    matches!(result, Err(IpcError::Io(error)) if error.kind() == kind)
}

/// Un cliente que no lee: lo que se le manda no cabe, y quien escribe no se queda esperándolo.
#[test]
fn un_cliente_que_no_lee_no_bloquea_a_quien_le_escribe() {
    let endpoint = endpoint("nolee");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (_client, mut connection) = pair(&mut server, &endpoint);
    let written = connection.within(SHORT).write_all(&vec![0; 1024 * 1024]);
    let kind = written.expect_err("no cabe").kind();
    assert_eq!(kind, ErrorKind::TimedOut);
}

#[test]
fn un_cliente_mudo_no_frena_a_los_demas() {
    let endpoint = endpoint("mudo");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (_mute, mut waiting) = pair(&mut server, &endpoint);
    let stuck = thread::spawn(move || server::read_request(&mut waiting.within(PLENTY)));
    let (mut client, mut connection) = pair(&mut server, &endpoint);
    client.within(PLENTY).write_all(b"hola").expect("sale");
    let mut received = [0; 4];
    connection
        .within(PLENTY)
        .read_exact(&mut received)
        .expect("llega");
    assert_eq!(&received, b"hola");
    assert!(!stuck.is_finished(), "el mudo sigue esperando");
    server.stopper().stop();
    stuck.join().expect("termina").expect_err("se ha parado");
}

#[test]
fn un_cliente_que_anuncia_demasiado_se_rechaza() {
    let endpoint = endpoint("anuncia");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (mut client, mut connection) = pair(&mut server, &endpoint);
    client
        .within(PLENTY)
        .write_all(&u32::MAX.to_le_bytes())
        .expect("sale");
    let read = server::read_request(&mut connection.within(PLENTY));
    assert!(
        matches!(
            read,
            Err(IpcError::TooLarge {
                max: MAX_REQUEST_BYTES
            })
        ),
        "{read:?}"
    );
}

/// Se corta en medio de un mensaje, y su sitio sirve para el siguiente.
#[test]
fn un_cliente_que_se_va_a_medias_deja_su_sitio() {
    let endpoint = endpoint("medias");
    let mut server = PipeServer::for_tests(&endpoint, 1, 1).expect("se crea");
    for _ in 0..3 {
        let (mut client, mut connection) = pair(&mut server, &endpoint);
        client
            .within(PLENTY)
            .write_all(&[100, 0, 0, 0, b'{'])
            .expect("sale");
        assert!(connection.is_open());
        drop(client);
        let read = server::read_request(&mut connection.within(PLENTY));
        assert!(matches!(read, Err(IpcError::Truncated)), "{read:?}");
        assert!(!connection.is_open());
    }
}

/// Conecta y se va antes de que nadie lo atienda.
#[test]
fn un_cliente_que_se_va_enseguida_no_estropea_el_servidor() {
    let endpoint = endpoint("seva");
    let mut server = PipeServer::for_tests(&endpoint, 1, 1).expect("se crea");
    drop(connect(&endpoint));
    let waiting = thread::spawn(move || connect(&endpoint));
    // El que se fue puede llegar a salir o no; el otro, siempre.
    loop {
        let mut connection = accept(&mut server);
        if connection.is_open() {
            break;
        }
    }
    waiting.join().expect("conecta");
}

// --- La parada ---

#[test]
fn parar_corta_la_espera_de_un_cliente_nuevo() {
    let endpoint = endpoint("para");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let stopper = server.stopper();
    let waiting = thread::spawn(move || server.accept().map(|accepted| accepted.is_none()));
    thread::sleep(SHORT);
    stopper.stop();
    let stopped = in_time("parar", move || waiting.join().expect("termina"));
    assert!(stopped.expect("sin error"));
}

#[test]
fn parar_no_espera_a_un_cliente_mudo_ni_a_uno_que_no_lee() {
    let endpoint = endpoint("corta");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (_mute, mut reading) = pair(&mut server, &endpoint);
    let (_deaf, mut writing) = pair(&mut server, &endpoint);
    let (_idle, finishing) = pair(&mut server, &endpoint);
    let hour = Duration::from_secs(3600);
    let read = thread::spawn(move || server::read_request(&mut reading.within(hour)));
    let write = thread::spawn(move || writing.within(hour).write_all(&vec![0; 1024 * 1024]));
    let finish = thread::spawn(move || finishing.finish(hour));
    thread::sleep(SHORT);
    // Soltar el servidor también lo para.
    drop(server);
    in_time("parar", move || {
        let read = read.join().expect("termina");
        assert!(is_io(&read, ErrorKind::ConnectionAborted), "{read:?}");
        let write = write.join().expect("termina").expect_err("cortada");
        assert_eq!(write.kind(), ErrorKind::ConnectionAborted);
        finish.join().expect("termina");
    });
}

#[test]
fn el_cliente_se_entera_de_que_el_servicio_ha_parado() {
    let endpoint = endpoint("entera");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (mut client, connection) = pair(&mut server, &endpoint);
    let waiting = thread::spawn(move || client::read_notice(&mut client.unlimited()));
    drop((connection, server));
    let notice = in_time("avisos", move || waiting.join().expect("termina"));
    assert!(matches!(notice, Err(IpcError::Closed)), "{notice:?}");
}

// --- El cliente no se cree a cualquiera ---

#[test]
fn sin_servidor_el_servicio_no_esta_en_marcha() {
    let missing = PipeClient::connect(&endpoint("nohay"), PLENTY);
    assert!(matches!(missing, Err(ConnectError::NotRunning)));
}

/// El pipe existe y contesta, pero no lo ha creado un administrador ni el sistema.
#[test]
fn un_pipe_de_otro_dueno_no_es_el_servicio() {
    let endpoint = endpoint_like_service("dueno");
    let _server = PipeServer::for_tests(&endpoint, 1, 1).expect("se crea");
    let fooled = PipeClient::connect(&endpoint, PLENTY);
    assert!(matches!(fooled, Err(ConnectError::NotTheService)));
}

#[test]
fn hacen_falta_el_dueno_y_el_proceso_del_servicio() {
    let system = "S-1-5-18";
    let elevated = Endpoint::for_tests(&name("proceso"), TestServer::Elevated(1234));
    elevated.check_server(system, 1234).expect("es él");
    elevated
        .check_server("S-1-5-32-544", 1234)
        .expect("es él: LocalSystem crea a nombre de Administradores");
    for (owner, pid) in [(system, 1235), (whoami().as_str(), 1234), ("", 1234)] {
        let checked = elevated.check_server(owner, pid);
        assert!(
            matches!(checked, Err(ConnectError::NotTheService)),
            "{owner} {pid}: {checked:?}"
        );
    }
    // Un servicio que no existe no puede haber creado nada.
    let missing = TestServer::Service("ReWALL-test-no-existe".to_owned());
    let checked = Endpoint::for_tests(&name("servicio"), missing).check_server(system, 1234);
    assert!(
        matches!(checked, Err(ConnectError::NotTheService)),
        "{checked:?}"
    );
}

/// El proceso de un servicio de verdad: BFE está en marcha en cualquier Windows.
#[test]
fn el_proceso_de_un_servicio_se_sabe_sin_administrador() {
    let pid = crate::services::service_process("BFE").expect("se consulta");
    let endpoint = Endpoint::for_tests(&name("bfe"), TestServer::Service("BFE".to_owned()));
    let pid = pid.expect("está en marcha");
    endpoint.check_server("S-1-5-18", pid).expect("es él");
    let other = endpoint.check_server("S-1-5-18", std::process::id());
    assert!(
        matches!(other, Err(ConnectError::NotTheService)),
        "{other:?}"
    );
}

/// Un servidor falso que intenta hacerse pasar por quien se le conecta solo consigue saber quién es.
#[test]
fn el_servidor_no_puede_suplantar_al_cliente() {
    let endpoint = endpoint("suplanta");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (mut client, mut connection) = pair(&mut server, &endpoint);
    client.within(PLENTY).write_all(b"x").expect("sale");
    // Windows no deja suplantar a nadie hasta haber leído algo suyo.
    connection
        .within(PLENTY)
        .read_exact(&mut [0])
        .expect("llega");
    assert_eq!(impersonation_level(&connection), SecurityIdentification);
}

/// Suplanta al cliente en este hilo, mira hasta dónde se le deja y vuelve a ser quien era.
fn impersonation_level(connection: &Connection) -> SECURITY_IMPERSONATION_LEVEL {
    let mut level = SECURITY_IMPERSONATION_LEVEL::default();
    let mut returned = 0;
    let mut token = HANDLE::default();
    // SAFETY: el pipe está abierto, las salidas son válidas y se pasa el tamaño de `level`; se deja de
    // suplantar antes de volver. El token se cierra al soltar `token`.
    unsafe {
        ImpersonateNamedPipeClient(raw(connection.handle())).expect("se suplanta");
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token);
        RevertToSelf().expect("se deja de suplantar");
        opened.expect("se abre el token");
        let token = OwnedHandle::from_raw_handle(token.0);
        GetTokenInformation(
            raw(&token),
            TokenImpersonationLevel,
            Some((&raw mut level).cast()),
            u32::try_from(size_of_val(&level)).expect("cabe"),
            &mut returned,
        )
        .expect("se consulta");
    }
    level
}

// --- Quién puede pedir un cambio ---

/// El pipe y el servidor de [`cliente_en_otro_proceso`]: `<nombre>|<proceso>`.
const CHILD_ENV: &str = "REWALL_TEST_PIPE";

/// No es un test: es lo que hace una copia de este ejecutable cuando otro test la lanza
/// ([`Install::launch`]). Pide un cambio y espera la respuesta.
#[test]
fn cliente_en_otro_proceso() {
    let Ok(value) = std::env::var(CHILD_ENV) else {
        return;
    };
    let (name, pid) = value.split_once('|').expect("nombre y proceso");
    let pid = pid.parse().expect("un número");
    let mut client = connect(&Endpoint::for_tests(name, TestServer::ThisUser(pid)));
    client::handshake(&mut client.within(PLENTY)).expect("misma versión");
    client::send_change(&mut client.within(PLENTY), &mute()).expect("sale");
    client::read_response(&mut client.within(PLENTY)).expect("vuelve");
}

/// Una instalación de mentira: una carpeta con este ejecutable como `rewall-ui.exe`, y otra al lado.
struct Install {
    tree: TempTree,
}

impl Install {
    fn new(tag: &str) -> Self {
        let tree = TempTree::new(&format!("pipe-{tag}"));
        let install = Self { tree };
        for folder in [install.folder(), install.elsewhere()] {
            std::fs::create_dir_all(folder).expect("se crea la carpeta");
        }
        std::fs::copy(own_exe(), install.ui()).expect("se copia");
        install
    }

    fn folder(&self) -> PathBuf {
        self.tree.root.join("ReWALL")
    }

    fn ui(&self) -> PathBuf {
        self.folder().join(UI_PROGRAM)
    }

    /// La carpeta de otro programa, donde escribe cualquiera.
    fn elsewhere(&self) -> PathBuf {
        self.tree.root.join("otra")
    }

    /// Lanza `program` como cliente, y dice si puede pedir el cambio que manda. `before` se ejecuta con
    /// el cliente ya conectado, antes de comprobar quién es.
    fn verdict(&self, tag: &str, program: &Path, before: impl FnOnce()) -> Result<(), NotUi> {
        let installation = Installation::for_tests(&self.folder()).expect("se lee");
        self.verdict_with(tag, program, before, &installation)
    }

    fn verdict_with(
        &self,
        tag: &str,
        program: &Path,
        before: impl FnOnce(),
        installation: &Installation,
    ) -> Result<(), NotUi> {
        let endpoint = endpoint(tag);
        let mut server = PipeServer::new(&endpoint).expect("se crea");
        let mut child = launch(program, tag);
        let mut connection = accept(&mut server);
        assert_eq!(connection.peer().pid(), child.id());
        server::handshake(&mut connection.within(PLENTY)).expect("misma versión");
        let request = server::read_request(&mut connection.within(PLENTY)).expect("llega");
        let Some(Request::Change(change)) = request else {
            panic!("no es un cambio: {request:?}");
        };
        before();
        let verdict = connection.peer().verify_ui(installation).map(|ui| {
            assert_eq!(change.authorize(&ui), mute());
        });
        let response = match verdict {
            Ok(()) => Response::Done,
            Err(_) => Response::Refused(Refusal::NotAllowed),
        };
        server::send_response(&mut connection.within(PLENTY), &response).expect("sale");
        connection.finish(PLENTY);
        assert!(child.wait().expect("termina").success());
        verdict
    }
}

fn own_exe() -> PathBuf {
    std::env::current_exe().expect("este ejecutable")
}

/// Una copia de este ejecutable, que hace [`cliente_en_otro_proceso`].
fn launch(program: &Path, tag: &str) -> Child {
    Command::new(program)
        .args(["--exact", "pipe::tests::cliente_en_otro_proceso"])
        .env(CHILD_ENV, format!("{}|{}", name(tag), std::process::id()))
        .stdout(Stdio::null())
        .spawn()
        .expect("arranca")
}

#[test]
fn la_interfaz_instalada_puede_pedir_un_cambio() {
    let install = Install::new("ui");
    assert_eq!(install.verdict("ui", &install.ui(), || ()), Ok(()));
}

#[test]
fn otro_programa_no_puede_pedir_un_cambio() {
    let install = Install::new("otro");
    // Ni desde la carpeta de instalación.
    let other = install.folder().join("rewall.exe");
    std::fs::copy(own_exe(), &other).expect("se copia");
    assert_eq!(
        install.verdict("otro", &other, || ()),
        Err(NotUi::OtherProgram)
    );
}

#[test]
fn una_copia_de_la_interfaz_en_otra_carpeta_no_vale() {
    let install = Install::new("copia");
    let copy = install.elsewhere().join(UI_PROGRAM);
    std::fs::copy(install.ui(), &copy).expect("se copia");
    assert_eq!(
        install.verdict("copia", &copy, || ()),
        Err(NotUi::OtherProgram)
    );
}

/// Es el mismo archivo, pero en una carpeta donde otro puede dejarle las DLL que cargue.
#[test]
fn un_enlace_duro_a_la_interfaz_no_vale() {
    let install = Install::new("duro");
    let link = install.elsewhere().join(UI_PROGRAM);
    std::fs::hard_link(install.ui(), &link).expect("se enlaza");
    assert_eq!(
        install.verdict("duro", &link, || ()),
        Err(NotUi::OtherProgram)
    );
}

/// La ruta de un cliente es la de su archivo, no la del enlace por el que se lanzó: ningún enlace le da
/// la de otro.
#[test]
fn lanzar_la_interfaz_por_un_enlace_da_su_ruta_de_verdad() {
    let install = Install::new("lanzada");
    let link = install.tree.root.join("enlace");
    junction(&link, &install.folder());
    let endpoint = endpoint("lanzada");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let mut child = launch(&link.join(UI_PROGRAM), "lanzada");
    let program = accept(&mut server).peer().program().to_path_buf();
    child.kill().expect("se termina");
    child.wait().expect("termina");
    std::fs::remove_dir(link).expect("se quita el enlace");
    let real = std::fs::canonicalize(install.ui()).expect("existe");
    assert_eq!(std::fs::canonicalize(&program).expect("existe"), real);
    assert!(!program.to_string_lossy().contains("enlace"), "{program:?}");
}

/// Con el programa ya en marcha, se cambia su carpeta por un enlace a la de instalación: la ruta desde
/// la que arrancó pasa a llevar a la interfaz de verdad.
#[test]
fn cambiar_la_carpeta_por_un_enlace_a_la_instalacion_no_vale() {
    let install = Install::new("cambiazo");
    let fake = install.elsewhere().join(UI_PROGRAM);
    std::fs::copy(own_exe(), &fake).expect("se copia");
    let swap = || {
        let aside = install.tree.root.join("apartado.exe");
        std::fs::rename(&fake, aside).expect("se aparta");
        std::fs::remove_dir(install.elsewhere()).expect("se borra la carpeta");
        junction(&install.elsewhere(), &install.folder());
        assert!(fake.exists(), "ahora lleva a la interfaz de verdad");
    };
    assert_eq!(
        install.verdict("cambiazo", &fake, swap),
        Err(NotUi::OtherProgram)
    );
    // Se quita el enlace, y no lo que hay detrás.
    std::fs::remove_dir(install.elsewhere()).expect("se quita el enlace");
}

fn junction(link: &Path, target: &Path) {
    let made = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, target])
        .stdout(Stdio::null())
        .status()
        .expect("se ejecuta mklink");
    assert!(made.success());
}

/// Cualquier usuario puede leer la interfaz, y quien la abre sin compartirla no se la deja abrir a nadie más:
/// tampoco a quien tiene que comprobarla.
#[test]
fn acaparar_el_archivo_de_la_interfaz_no_impide_un_cambio() {
    let install = Install::new("suya");
    let mut held = None;
    let hold = || {
        let exclusive = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(install.ui());
        held = exclusive.ok();
    };
    assert_eq!(install.verdict("suya", &install.ui(), hold), Ok(()));
    drop(held);
}

/// F-76ce55b268: si otro la tiene abierta en exclusiva cuando arranca el servicio, se vuelve a intentar
/// hasta tenerla. Si no, quien la acapara puede volver a hacerlo cuando quiera.
#[test]
fn una_interfaz_acaparada_al_arrancar_se_coge_en_cuanto_se_suelta() {
    let install = Install::new("tarde");
    let exclusive = || {
        OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(install.ui())
    };
    let first = exclusive().expect("nadie la tiene todavía");
    let installation = Installation::for_tests(&install.folder()).expect("se lee");
    let hold = installation.ui_hold();
    assert!(!hold.is_held());
    drop(first);
    let deadline = Instant::now() + PLENTY;
    while exclusive().is_ok() {
        assert!(Instant::now() < deadline, "la instalación no la ha cogido");
        thread::sleep(Duration::from_millis(50));
    }
    assert!(hold.is_held());
    drop(installation);
    assert!(!hold.is_held());
    assert!(exclusive().is_ok(), "al soltar la instalación se suelta");
}

/// El servicio va firmado y lo que hay en la carpeta de instalación no.
#[test]
fn una_interfaz_sin_la_firma_del_servicio_no_vale() {
    let install = Install::new("firma");
    let windows = std::env::var("SystemRoot").expect("Windows");
    let signed = Path::new(&windows).join(r"System32\cmd.exe");
    let installation = Installation::new(&install.folder(), &signed).expect("se lee");
    let verdict = install.verdict_with("firma", &install.ui(), || (), &installation);
    assert_eq!(verdict, Err(NotUi::Signature));
}

/// Si la interfaz no está donde debe, no se sabe: tampoco.
#[test]
fn sin_interfaz_instalada_nadie_puede_pedir_un_cambio() {
    let endpoint = endpoint("falta");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let (_client, connection) = pair(&mut server, &endpoint);
    let installation = Installation::for_tests(Path::new(r"C:\ReWALL-test-no-existe"))
        .expect("se lee la firma de este programa");
    let verdict = connection.peer().verify_ui(&installation).map(|_| ());
    assert!(matches!(verdict, Err(NotUi::Unknown(_))), "{verdict:?}");
}

/// El programa conecta, le deja la conexión a otro y termina.
#[test]
fn un_programa_que_ya_ha_terminado_no_puede_pedir_un_cambio() {
    let install = Install::new("muerto");
    let endpoint = endpoint("muerto");
    let mut server = PipeServer::new(&endpoint).expect("se crea");
    let mut child = launch(&install.ui(), "muerto");
    let connection = accept(&mut server);
    child.kill().expect("se termina");
    child.wait().expect("termina");
    let installation = Installation::for_tests(&install.folder()).expect("se lee");
    let verdict = connection.peer().verify_ui(&installation).map(|_| ());
    assert_eq!(verdict, Err(NotUi::Exited));
}

// --- Los nombres de verdad ---

#[test]
fn los_tests_no_usan_el_pipe_de_una_instalacion() {
    assert_eq!(
        *Endpoint::rewall().path(),
        HSTRING::from(r"\\.\pipe\ReWALL")
    );
    let refused = std::panic::catch_unwind(|| {
        Endpoint::for_tests("ReWALL", TestServer::Elevated(std::process::id()))
    });
    assert!(refused.is_err());
}
