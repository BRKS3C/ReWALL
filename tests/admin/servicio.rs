//! `rewall-service` de verdad: instalarlo, arrancarlo, pararlo y quitarlo sin dejar rastro (prompt 24).
//!
//! Nunca se toca una instalación real: el servicio y su carpeta de `%ProgramFiles%` se llaman
//! `ReWALL-test-<proceso>`. Lo que queda en Windows no se le pregunta a ReWALL, sino al registro
//! (`reg.exe`), a `sc.exe` y a `whoami.exe`.
//!
//! Necesitan `rewall-service.exe`, `rewall.exe` y `rewall-ui.exe` en `target\debug`:
//! `run-admin-tests.ps1` los compila antes.

use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, PipeReader};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use rewall_model::{EventCollectionStatus, Lang, NetEventKind};
use rewall_service::SERVICE_PROGRAM;
use rewall_service::setup::{self, CLI_PROGRAM, Failure, Leftover, Setup, SetupError};
use rewall_sys::pipe::UI_PROGRAM;
use rewall_sys::service::{self, Host, Service, ServiceError, State};
use rewall_sys::test_support::unelevated::Unelevated;
use rewall_sys::ui::{Toast, Toasts, init_notification_thread};
use rewall_sys::wfp::test_support::{TEST_BLOCK_ADDR, TEST_BLOCK_PORT, TestBlockSession};
use rewall_sys::wfp::{self, Engine};

use crate::{TempDir, require_admin};

/// De sobra para cualquier paso en un PC cargado.
pub(crate) const PLENTY: Duration = Duration::from_secs(60);

/// El servicio de Windows que da WFP: sin él, ReWALL no tiene nada que hacer.
const BFE: &str = "BFE";

/// El único privilegio del servicio (D7): el que tienen todos los procesos, para atravesar carpetas.
const ONLY_PRIVILEGE: &str = "SeChangeNotifyPrivilege";

/// `ERROR_SERVICE_DOES_NOT_EXIST`.
const NO_SUCH_SERVICE: i32 = 1060;

/// Lo que arranca con la sesión de cualquier usuario.
const RUN_KEY: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";

/// Donde Windows apunta cada icono de bandeja que ha visto del usuario.
const NOTIFY_ICONS: &str = r"HKCU\Control Panel\NotifyIconSettings";

// --- La instalación de prueba ---

fn program_files() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramFiles").expect("ProgramFiles"))
}

/// Un programa ya compilado: está en alguna carpeta por encima de la de este ejecutable.
fn built(name: &str) -> PathBuf {
    std::env::current_exe()
        .expect("este ejecutable")
        .ancestors()
        .skip(1)
        .map(|folder| folder.join(name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("falta {name}: lo compila run-admin-tests.ps1"))
}

/// Una instalación con un nombre propio. Al soltarla se quita todo a la fuerza y sin pasar por ReWALL,
/// también si el test falla.
pub(crate) struct Trial {
    pub(crate) name: String,
    setup: Setup,
    folder: PathBuf,
    /// Donde guarda su historial.
    pub(crate) data: PathBuf,
    /// De donde se copian los programas.
    pub(crate) from: TempDir,
    /// El servicio la enciende. Se suelta al final, ya sin él.
    _collection: Collection,
}

/// La recogida de eventos de WFP, que al soltarla queda como estaba, también si el test falla.
pub(crate) struct Collection {
    before: EventCollectionStatus,
}

impl Collection {
    pub(crate) fn status() -> EventCollectionStatus {
        Engine::open()
            .and_then(|engine| engine.event_collection_status())
            .expect("se lee la recogida")
    }

    pub(crate) fn keep() -> Self {
        Self {
            before: Self::status(),
        }
    }

    pub(crate) fn set(on: bool) {
        Engine::open()
            .and_then(|engine| engine.set_event_collection(on))
            .expect("se cambia la recogida");
    }
}

impl Drop for Collection {
    fn drop(&mut self) {
        if let Some(on) = self.before.is_collecting()
            && Self::status() != self.before
        {
            Self::set(on);
        }
    }
}

impl Trial {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("ReWALL-test-{}-{number}", std::process::id());
        let from = TempDir::new(&format!("servicio-{number}"));
        for program in [SERVICE_PROGRAM, CLI_PROGRAM, UI_PROGRAM] {
            std::fs::copy(built(program), from.path().join(program)).expect("se copia");
        }
        let folder = program_files().join(&name);
        let setup = Setup::new(&name, &folder, from.path());
        let data = PathBuf::from(std::env::var_os("ProgramData").expect("ProgramData")).join(&name);
        Self {
            name,
            setup,
            folder,
            data,
            from,
            _collection: Collection::keep(),
        }
    }

    pub(crate) fn installed() -> Self {
        let trial = Self::new();
        trial.install().expect("se instala");
        trial
    }

    pub(crate) fn install(&self) -> Result<(), Failure> {
        setup::install(&self.setup, Lang::Es)
    }

    /// Pone en su lugar este ejecutable, que como servicio hace lo que diga ese test, y lo arranca. La cuenta, los
    /// privilegios y lo demás siguen como los dejó la instalación. Devuelve el archivo en el que lo cuenta.
    pub(crate) fn run_instead(&self, test: &str) -> PathBuf {
        self.service().stop(PLENTY).expect("se para");
        let own = std::env::current_exe().expect("este ejecutable");
        wait_until("que suelte su programa", || {
            std::fs::copy(&own, self.program()).is_ok()
        });
        let report = self.from.path().join("informe.txt");
        let command = format!(
            "\"{}\" --exact {test} --nocapture \"{ORDER}{}\"",
            self.program().display(),
            report.display()
        );
        assert_eq!(sc(&["config", &self.name, "binPath=", &command]), 0);
        self.service().start(PLENTY).expect("arranca");
        report
    }

    pub(crate) fn uninstall(&self) -> Result<bool, Failure> {
        setup::uninstall(&self.setup)
    }

    fn program(&self) -> PathBuf {
        self.folder.join(SERVICE_PROGRAM)
    }

    pub(crate) fn service(&self) -> Service {
        Service::open(&self.name)
            .expect("se abre el servicio")
            .expect("existe")
    }

    fn state(&self) -> State {
        self.service().status().expect("se consulta").state
    }

    fn pid(&self) -> u32 {
        self.service().status().expect("se consulta").process
    }

    /// Un valor de su clave del registro, como lo escribe `reg.exe`: tipo y dato.
    fn registry(&self, value: &str) -> (String, String) {
        let out = Command::new("reg")
            .args(["query", &self.key(), "/v", value])
            .output()
            .expect("se ejecuta reg");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let line = text
            .lines()
            .find_map(|line| line.trim().strip_prefix(value))
            .unwrap_or_else(|| panic!("no hay {value} en el registro:\n{text}"));
        let (kind, data) = line.trim().split_once("    ").expect("tipo y dato");
        (kind.to_owned(), data.trim().to_owned())
    }

    fn key(&self) -> String {
        format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", self.name)
    }

    /// Ni servicio, ni clave del registro, ni carpetas, ni proceso.
    pub(crate) fn assert_nothing_left(&self) {
        assert_eq!(sc(&["query", &self.name]), NO_SUCH_SERVICE, "queda él");
        assert_ne!(status("reg", &["query", &self.key()]), 0, "queda su clave");
        assert!(!self.folder.exists(), "queda su carpeta");
        let autostart = ["query", RUN_KEY, "/v", &self.name];
        assert_ne!(
            status("reg", &autostart),
            0,
            "sigue arrancando con la sesión"
        );
        let data = std::fs::symlink_metadata(&self.data);
        assert!(data.is_err(), "queda su historial");
        assert!(!self.settings().exists(), "quedan los ajustes del usuario");
        let mine = |line: &str| line.contains(self.name.as_str());
        assert!(!process_paths().lines().any(mine), "queda su proceso");
        for key in self.toast_keys() {
            assert_ne!(status("reg", &["query", &key]), 0, "queda {key}");
        }
    }

    /// La carpeta de ajustes de la interfaz de este usuario, con el nombre de la instalación.
    fn settings(&self) -> PathBuf {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA")).join(&self.name)
    }

    /// Las claves con las que se registran los avisos de este test.
    fn toast_keys(&self) -> [String; 2] {
        let (aumid, activator) = self.setup.toasts();
        [
            format!(r"HKLM\SOFTWARE\Classes\AppUserModelId\{aumid}"),
            format!(r"HKLM\SOFTWARE\Classes\CLSID\{activator}"),
        ]
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let deadline = Instant::now() + PLENTY;
        while sc(&["query", &self.name]) != NO_SUCH_SERVICE && Instant::now() < deadline {
            sc(&["stop", &self.name]);
            sc(&["delete", &self.name]);
            thread::sleep(Duration::from_millis(200));
        }
        status("reg", &["delete", RUN_KEY, "/v", &self.name, "/f"]);
        let _ = std::fs::remove_dir_all(self.settings());
        for key in self.toast_keys() {
            status("reg", &["delete", &key, "/f"]);
        }
        // Solo la interfaz de la carpeta de este test: nunca la de una instalación.
        let ui = self.folder.join(UI_PROGRAM).display().to_string();
        let stop =
            format!("Get-Process | Where-Object {{ $_.Path -eq '{ui}' }} | Stop-Process -Force");
        status(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &stop],
        );
        for folder in [&self.folder, &self.data] {
            // Sin seguir enlaces: si es uno, se borra el enlace.
            while std::fs::remove_dir_all(folder).is_err()
                && std::fs::remove_dir(folder).is_err()
                && std::fs::symlink_metadata(folder).is_ok()
                && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// El código de salida de un programa de Windows, sin lo que escriba.
fn status(program: &str, args: &[&str]) -> i32 {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|error| panic!("se ejecuta {program}: {error}"))
        .code()
        .expect("termina solo")
}

fn sc(args: &[&str]) -> i32 {
    status("sc", args)
}

/// La ruta de cada proceso en marcha.
fn process_paths() -> String {
    let query = "Get-CimInstance Win32_Process | ForEach-Object { $_.ExecutablePath }";
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", query])
        .output()
        .expect("se ejecuta powershell");
    assert!(out.status.success(), "no se leen los procesos");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

pub(crate) fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PLENTY;
    while !done() {
        assert!(Instant::now() < deadline, "no ocurre: {what}");
        thread::sleep(Duration::from_millis(100));
    }
}

fn why(result: Result<impl Sized, Failure>) -> SetupError {
    let failure = result.err().expect("tiene que fallar");
    assert!(failure.left.is_empty(), "quedan restos: {failure}");
    failure.why
}

// --- Instalar, arrancar, parar y quitar ---

#[test]
fn se_instala_arranca_para_y_se_quita_sin_dejar_nada() {
    require_admin();
    let trial = Trial::installed();
    assert_eq!(trial.state(), State::Running, "instalar lo arranca");
    let path = trial.program().display().to_string().to_lowercase();
    let running = |paths: String| paths.to_lowercase().lines().any(|line| line.trim() == path);
    assert!(running(process_paths()), "se ejecuta el programa instalado");

    let started = Instant::now();
    trial.service().stop(PLENTY).expect("se para");
    println!("servicio: parado en {:?}", started.elapsed());
    let stopped = trial.service().status().expect("se consulta");
    assert_eq!((stopped.state, stopped.exit_code), (State::Stopped, 0));
    wait_until("que termine su proceso", || !running(process_paths()));
    trial.service().stop(PLENTY).expect("parado ya estaba");

    trial.service().start(PLENTY).expect("arranca otra vez");
    assert_eq!(trial.state(), State::Running);
    trial.service().start(PLENTY).expect("en marcha ya estaba");

    // Se quita en marcha.
    assert!(trial.uninstall().expect("se quita"), "estaba instalado");
    trial.assert_nothing_left();
    assert!(!trial.uninstall().expect("no falla"), "ya no estaba");
}

#[test]
fn se_quita_tambien_parado() {
    require_admin();
    let trial = Trial::installed();
    trial.service().stop(PLENTY).expect("se para");
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

/// La cuenta, los privilegios, las comillas y lo demás de D7, leído del registro.
#[test]
fn queda_configurado_como_dice_el_plan() {
    require_admin();
    let trial = Trial::installed();
    let text = |kind: &str, data: &str| (kind.to_owned(), data.to_owned());
    assert_eq!(
        trial.registry("ObjectName"),
        text("REG_SZ", "LocalSystem"),
        "la cuenta"
    );
    // Sin comillas, Windows probaría antes `C:\Program.exe`.
    let quoted = format!("\"{}\"", trial.program().display());
    assert!(quoted.contains(' '), "la ruta de prueba lleva un espacio");
    assert_eq!(
        trial.registry("ImagePath"),
        text("REG_EXPAND_SZ", &quoted),
        "la ruta, entre comillas y sin nada más"
    );
    assert_eq!(
        trial.registry("RequiredPrivileges"),
        text("REG_MULTI_SZ", ONLY_PRIVILEGE)
    );
    // SERVICE_SID_TYPE_UNRESTRICTED, SERVICE_WIN32_OWN_PROCESS y SERVICE_AUTO_START.
    assert_eq!(
        trial.registry("ServiceSidType"),
        text("REG_DWORD", "0x1"),
        "el SID de servicio"
    );
    assert_eq!(trial.registry("Type"), text("REG_DWORD", "0x10"));
    assert_eq!(trial.registry("Start"), text("REG_DWORD", "0x2"));
    assert_eq!(
        trial.registry("DependOnService"),
        text("REG_MULTI_SZ", BFE),
        "arranca después de WFP"
    );
    assert!(!trial.registry("Description").1.is_empty());
}

/// `FailureActions` es un SERVICE_FAILURE_ACTIONS con las acciones detrás.
#[test]
fn si_falla_se_reinicia_con_esperas_crecientes() {
    require_admin();
    let trial = Trial::installed();
    let (kind, hex) = trial.registry("FailureActions");
    assert_eq!(kind, "REG_BINARY");
    let bytes: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hexadecimal"))
        .collect();
    let words: Vec<u32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect();
    let (count, actions) = (words[3], &words[5..]);
    assert!(words[0] > 0, "sin fallos un tiempo, se empieza de nuevo");
    assert!(count >= 3, "{count} acciones");
    assert_eq!(actions.len(), 2 * count as usize);
    let restart = 1;
    assert!(actions.iter().step_by(2).all(|kind| *kind == restart));
    let delays: Vec<u32> = actions.iter().skip(1).step_by(2).copied().collect();
    assert!(delays.windows(2).all(|d| d[0] < d[1]), "{delays:?}");
    assert!(delays[0] >= 1000, "nunca al instante: {delays:?}");
    // También si termina él solo con un error, no solo si se cae.
    assert_eq!(
        trial.registry("FailureActionsOnNonCrashFailures"),
        ("REG_DWORD".to_owned(), "0x1".to_owned())
    );

    // Y de verdad: se mata su proceso y Windows arranca otro.
    let before = trial.pid();
    let killed = Instant::now();
    assert_eq!(status("taskkill", &["/f", "/pid", &before.to_string()]), 0);
    wait_until("que Windows lo reinicie", || {
        let now = trial.service().status().expect("se consulta");
        now.state == State::Running && now.process != before
    });
    println!("servicio: reiniciado en {:?}", killed.elapsed());
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

// --- La interfaz (prompt 30) ---

/// Lo que dice `reg query` de un valor, o `None` si no está.
fn value_of(key: &str, value: &str) -> Option<String> {
    let out = Command::new("reg")
        .args(["query", key, "/v", value])
        .output()
        .expect("se ejecuta reg");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    out.status.success().then(|| {
        let line = text
            .lines()
            .find_map(|line| line.trim().strip_prefix(value))
            .expect("el valor");
        let (_, data) = line.trim().split_once("    ").expect("tipo y dato");
        data.trim().to_owned()
    })
}

/// Una entrada como las que apunta Windows de un icono de bandeja, que se borra al soltarla.
struct IconEntry(String);

impl IconEntry {
    fn add(name: &str, program: &Path) -> Self {
        let key = format!(r"{NOTIFY_ICONS}\{name}");
        let program = program.display().to_string();
        let args = ["add", &key, "/v", "ExecutablePath", "/d", &program, "/f"];
        assert_eq!(status("reg", &args), 0);
        Self(key)
    }

    fn exists(&self) -> bool {
        status("reg", &["query", &self.0]) == 0
    }
}

impl Drop for IconEntry {
    fn drop(&mut self) {
        status("reg", &["delete", &self.0, "/f"]);
    }
}

#[test]
fn la_interfaz_arranca_con_la_sesion_y_al_quitar_se_cierra_y_no_queda_nada() {
    require_admin();
    let trial = Trial::installed();
    let ui = trial.folder.join(UI_PROGRAM);
    assert!(ui.is_file(), "se instala la interfaz");
    // Entre comillas: sin ellas, Windows probaría antes `C:\Program.exe`.
    let command = format!("\"{}\"", ui.display());
    assert_eq!(value_of(RUN_KEY, &trial.name), Some(command));

    let mut running = Command::new(&ui).spawn().expect("arranca la interfaz");
    thread::sleep(Duration::from_secs(2));
    assert!(running.try_wait().expect("se consulta").is_none(), "sigue");
    let mine = IconEntry::add(&format!("{}-a", trial.name), &ui);
    // Los ajustes que habría guardado la ventana.
    std::fs::create_dir(trial.settings()).expect("se crea la carpeta de ajustes");
    std::fs::write(trial.settings().join("settings.json"), b"{}").expect("se escribe");
    let other = Path::new(r"C:\ReWALL-test-otro\rewall-ui.exe");
    let theirs = IconEntry::add(&format!("{}-b", trial.name), other);

    let closing = Instant::now();
    assert!(trial.uninstall().expect("se quita"));
    println!("interfaz: cerrada y quitada en {:?}", closing.elapsed());
    let ended = running.wait().expect("ha terminado");
    // Se cierra ella, y quita su icono; terminada a la fuerza saldría con 1.
    assert_eq!(ended.code(), Some(0), "no se ha cerrado sola");
    trial.assert_nothing_left();
    assert!(!mine.exists(), "queda lo que Windows apuntó de su icono");
    assert!(theirs.exists(), "se ha borrado el de otro programa");
}

/// Cuántos avisos de `aumid` quedan en el centro de notificaciones de este usuario.
fn toasts_of(aumid: &str) -> String {
    let script = format!(
        "$null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, \
         ContentType = WindowsRuntime]; \
         @([Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory('{aumid}')).Count"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("se ejecuta powershell");
    assert!(out.status.success(), "no se leen los avisos: {out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn los_avisos_se_registran_y_al_quitar_no_queda_ninguno_ni_su_rastro() {
    require_admin();
    let trial = Trial::installed();
    let (aumid, activator) = trial.setup.toasts();
    let [aumid_key, clsid_key] = trial.toast_keys();
    let ui = trial.folder.join(UI_PROGRAM);
    let icon = trial.folder.join("rewall-aviso.png");
    assert!(icon.is_file(), "se instala el logo");
    assert_eq!(
        value_of(&aumid_key, "IconUri"),
        Some(icon.display().to_string())
    );
    assert_eq!(
        value_of(&aumid_key, "CustomActivator"),
        Some(activator.to_string())
    );
    // La orden por defecto del activador, entre comillas.
    let command = format!("\"{}\" -ToastActivated", ui.display());
    let server = format!(r"{clsid_key}\LocalServer32");
    let out = Command::new("reg")
        .args(["query", &server, "/ve"])
        .output()
        .expect("se ejecuta reg");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&command),
        "{out:?}"
    );

    // Un aviso en el centro de notificaciones, y lo que Windows apunta de ellos.
    init_notification_thread();
    Toasts::new(aumid)
        .show(&Toast {
            tag: "p1".to_owned(),
            lines: vec!["Prueba de ReWALL".to_owned()],
            foot: String::new(),
            actions: Vec::new(),
            launch: String::new(),
        })
        .expect("se enseña");
    wait_until("que llegue el aviso", || toasts_of(aumid) == "1");
    let settings =
        format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings\{aumid}");
    wait_until("que Windows lo apunte", || {
        status("reg", &["query", &settings]) == 0
    });
    let other = format!("{settings}-otro");
    assert_eq!(status("reg", &["add", &other, "/f"]), 0);

    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
    assert_eq!(toasts_of(aumid), "0", "queda un aviso");
    assert_ne!(
        status("reg", &["query", &settings]),
        0,
        "quedan sus ajustes"
    );
    let backup =
        format!(r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup\{aumid}");
    assert_ne!(status("reg", &["query", &backup]), 0, "queda su copia");
    let kept = status("reg", &["query", &other]);
    status("reg", &["delete", &other, "/f"]);
    assert_eq!(kept, 0, "se ha borrado lo de otra aplicación");
}

/// Un arranque con el mismo nombre que ejecuta otra cosa no es de ReWALL.
#[test]
fn al_quitar_no_se_toca_un_arranque_ajeno() {
    require_admin();
    let trial = Trial::installed();
    let foreign = r"C:\Windows\System32\cmd.exe /c exit";
    let args = ["add", RUN_KEY, "/v", &trial.name, "/d", foreign, "/f"];
    assert_eq!(status("reg", &args), 0);
    assert!(trial.uninstall().expect("se quita"));
    assert_eq!(value_of(RUN_KEY, &trial.name).as_deref(), Some(foreign));
}

// --- Lo que puede hacer el servicio, y lo que pueden hacerle ---

/// Delante de lo que se le pide a este ejecutable cuando hace de servicio. No puede ser el principio del
/// nombre de un test: también va en la orden.
const ORDER: &str = "informe=";

/// No es un test: es lo que hace este ejecutable cuando Windows lo arranca como servicio, con el
/// archivo donde contarlo detrás de [`ORDER`].
#[test]
fn servicio_en_otro_proceso() {
    if report_path().is_none() {
        return require_admin();
    }
    service::run(probe).expect("lo arranca Windows");
}

pub(crate) fn report_path() -> Option<PathBuf> {
    std::env::args().find_map(|arg| Some(PathBuf::from(arg.strip_prefix(ORDER)?)))
}

/// Lo que cuenta este ejecutable cuando hace de servicio.
pub(crate) struct Report {
    path: PathBuf,
    text: String,
}

impl Report {
    pub(crate) fn new() -> Option<Self> {
        let path = report_path()?;
        let text = String::new();
        Some(Self { path, text })
    }

    /// Añade una línea. El archivo se cambia entero o nada: el test lo lee mientras tanto.
    pub(crate) fn tell(&mut self, line: &str) {
        let _ = writeln!(self.text, "{line}");
        let draft = self.path.with_extension("borrador");
        let _ = std::fs::write(&draft, &self.text);
        let _ = std::fs::rename(&draft, &self.path);
    }
}

/// Cuenta quién es, abre WFP como lo abrirá ReWALL y espera el descarte de prueba.
fn probe(host: &Host) -> Result<(), u32> {
    let mut report = Report::new().ok_or(1u32)?;
    let mut tell = |line: &str| report.tell(line);
    host.ready();
    for args in [["/user", "/fo"], ["/groups", "/fo"], ["/priv", "/fo"]] {
        let out = Command::new("whoami")
            .args(args)
            .args(["csv", "/nh"])
            .output();
        tell(&match out {
            Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
            Err(error) => format!("whoami: {error}"),
        });
    }
    tell(&match Engine::open().and_then(|engine| engine.snapshot()) {
        Ok(state) => format!("estado: {} filtros", state.filters().len()),
        Err(error) => format!("estado: {error}"),
    });
    match wfp::subscribe() {
        Ok(events) => {
            tell("suscrito");
            while !host.wait_stop(Duration::ZERO) {
                let Ok(event) = events.recv_timeout(Duration::from_millis(100)) else {
                    continue;
                };
                if let NetEventKind::ClassifyDrop { filter_id, .. } = event.kind {
                    tell(&format!("descarte: {filter_id}."));
                }
            }
        }
        Err(error) => tell(&format!("suscripción: {error}")),
    }
    tell("parado");
    Ok(())
}

/// D7: con la cuenta y los privilegios que le pone la instalación, el servicio puede leer WFP y
/// recibir los descartes. El programa es este mismo ejecutable; lo demás no se toca.
#[test]
fn con_un_solo_privilegio_lee_wfp_y_recibe_los_descartes() {
    require_admin();
    let trial = Trial::installed();
    let report = trial.run_instead("servicio::servicio_en_otro_proceso");
    let read = || std::fs::read_to_string(&report).unwrap_or_default();
    wait_until("que se suscriba", || {
        let text = read();
        assert!(!text.contains("suscripción: "), "no se suscribe:\n{text}");
        text.contains("suscrito")
    });

    let text = read();
    assert!(text.contains("\"S-1-5-18\""), "no es LocalSystem:\n{text}");
    let privileges: Vec<&str> = text
        .lines()
        .filter_map(|line| line.trim_start_matches('"').split('"').next())
        .filter(|name| name.starts_with("Se") && name.ends_with("Privilege"))
        .collect();
    assert_eq!(privileges, [ONLY_PRIVILEGE], "los de su proceso");
    let sid = own_sid(&trial.name);
    assert!(text.contains(&sid), "sin su SID de servicio, {sid}");
    let filters = text
        .lines()
        .find_map(|line| line.strip_prefix("estado: ")?.strip_suffix(" filtros"));
    let filters: usize = filters.and_then(|n| n.parse().ok()).unwrap_or(0);
    assert!(filters > 0, "no lee WFP:\n{text}");
    println!("servicio: con {ONLY_PRIVILEGE} y nada más, lee {filters} filtros y se suscribe");

    let collecting = Engine::open()
        .and_then(|engine| engine.event_collection_status())
        .expect("se lee la recogida")
        .is_collecting();
    if collecting == Some(false) {
        println!("NO PROBADO: el descarte que recibe el servicio (la recogida está apagada)");
    } else {
        let block = TestBlockSession::open().expect("se crea el bloqueo de prueba");
        let wanted = format!("descarte: {}.", block.filter_id());
        let target = SocketAddr::new(IpAddr::V4(TEST_BLOCK_ADDR), TEST_BLOCK_PORT);
        wait_until("que reciba el descarte", || {
            let blocked = TcpStream::connect_timeout(&target, Duration::from_secs(1));
            assert!(blocked.is_err(), "192.0.2.1 está bloqueada");
            read().contains(&wanted)
        });
    }

    trial.service().stop(PLENTY).expect("se para");
    assert!(read().contains("parado"), "se le avisa de la parada");
    assert!(trial.uninstall().expect("se quita"), "sigue siendo suyo");
    trial.assert_nothing_left();
}

/// El SID de un servicio sale de su nombre.
fn own_sid(name: &str) -> String {
    let out = Command::new("sc")
        .args(["showsid", name])
        .output()
        .expect("se ejecuta sc");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .find(|word| word.starts_with("S-1-5-80-"))
        .expect("sc da su SID")
        .to_owned()
}

/// Un programa de Windows lanzado sin administrador.
fn unelevated(program: &str, args: &[&str]) -> (Unelevated, BufReader<PipeReader>) {
    let system =
        PathBuf::from(std::env::var_os("SystemRoot").expect("SystemRoot")).join("System32");
    let (process, output) =
        Unelevated::spawn(&system.join(program), args).expect("se lanza sin administrador");
    (process, BufReader::new(output))
}

const POWERSHELL: &str = r"WindowsPowerShell\v1.0\powershell.exe";

/// ¿Puede hacer esto en PowerShell un usuario sin administrador?
fn user_can(script: &str) -> bool {
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    let (process, _output) = unelevated(POWERSHELL, &["-NoProfile", "-Command", &script]);
    process.wait(PLENTY).expect("termina") == 0
}

/// Quien pudiera cambiar el programa o la configuración sería SYSTEM.
#[test]
fn un_usuario_sin_administrador_no_puede_tocarlo() {
    require_admin();
    let trial = Trial::installed();
    let write = |folder: &Path, name: &str| {
        let path = folder.join(name).display().to_string();
        user_can(&format!("[IO.File]::WriteAllText('{path}', 'x')"))
    };
    let rename = |folder: &Path| {
        let (from, to) = (folder.join(CLI_PROGRAM), folder.join("otro.exe"));
        let (from, to) = (from.display(), to.display());
        user_can(&format!("[IO.File]::Move('{from}', '{to}')"))
    };
    // En una carpeta suya sí puede: lo que falla en la otra son los permisos.
    assert!(write(trial.from.path(), "version.dll") && rename(trial.from.path()));
    for name in ["version.dll", SERVICE_PROGRAM, CLI_PROGRAM] {
        assert!(!write(&trial.folder, name), "escribe {name}");
    }
    assert!(!rename(&trial.folder));

    let sc = |args: &[&str]| unelevated("sc.exe", args).0.wait(PLENTY).expect("termina");
    // Consultarlo, sí: el cliente del pipe comprueba así quién le contesta.
    assert_eq!(sc(&["queryex", &trial.name]), 0, "se puede consultar");
    let access_denied = 5;
    for args in [
        &["stop", trial.name.as_str()][..],
        &["config", &trial.name, "start=", "disabled"],
        &["delete", &trial.name],
    ] {
        assert_eq!(sc(args), access_denied, "{args:?}");
    }
    assert_eq!(trial.state(), State::Running);
}

/// Un usuario sin administrador que intenta quedarse con un archivo: lo abre sin compartirlo. Al soltarlo
/// se termina.
struct Holder {
    _process: Unelevated,
    got_it: bool,
}

impl Holder {
    fn of(file: &Path) -> Self {
        let script = format!(
            "try {{ $f = [IO.File]::Open('{}', 'Open', 'Read', 'None'); 'abierto' }} \
             catch {{ 'denegado' }}; Start-Sleep 90",
            file.display()
        );
        let (process, mut output) = unelevated(POWERSHELL, &["-NoProfile", "-Command", &script]);
        let mut answer = String::new();
        output.read_line(&mut answer).expect("contesta");
        Self {
            _process: process,
            got_it: match answer.trim() {
                "abierto" => true,
                "denegado" => false,
                other => panic!("no se sabe si lo abre: {other}"),
            },
        }
    }
}

/// Windows no puede arrancar un programa que otro tiene abierto sin compartir, y no lo vuelve a intentar. A un
/// usuario que no lo puede escribir no le hace caso: comprobado en Windows 11 (26300).
#[test]
fn nadie_sin_administrador_impide_que_se_reinicie() {
    require_admin();
    let trial = Trial::installed();
    let own = trial.from.path().join(SERVICE_PROGRAM);
    let holder = Holder::of(&own);
    assert!(
        holder.got_it && std::fs::File::open(&own).is_err(),
        "con un archivo suyo sí lo impide"
    );
    let _holder = Holder::of(&trial.program());
    let before = trial.pid();
    assert_eq!(status("taskkill", &["/f", "/pid", &before.to_string()]), 0);
    wait_until("que Windows lo reinicie", || {
        trial.state() == State::Running && trial.pid() != before
    });
}

// --- Si algo falla a medias, se deshace ---

#[test]
fn si_el_programa_no_arranca_como_servicio_se_deshace_todo() {
    require_admin();
    let trial = Trial::new();
    // `rewall.exe` escribe la ayuda y termina: no es un servicio.
    std::fs::copy(built(CLI_PROGRAM), trial.from.path().join(SERVICE_PROGRAM)).expect("se copia");
    let error = why(trial.install());
    assert!(matches!(error, SetupError::Service(_)), "{error:?}");
    trial.assert_nothing_left();
}

#[test]
fn si_falta_un_programa_se_deshace_todo() {
    require_admin();
    for missing in [SERVICE_PROGRAM, CLI_PROGRAM] {
        let trial = Trial::new();
        std::fs::remove_file(trial.from.path().join(missing)).expect("se borra");
        let error = why(trial.install());
        assert!(matches!(error, SetupError::Source { .. }), "{error:?}");
        trial.assert_nothing_left();
    }
}

#[test]
fn instalar_dos_veces_no_rompe_lo_instalado() {
    require_admin();
    let trial = Trial::installed();
    let before = trial.pid();
    let error = why(trial.install());
    assert!(matches!(error, SetupError::AlreadyInstalled), "{error:?}");
    assert_eq!((trial.state(), trial.pid()), (State::Running, before));
    assert!(trial.program().is_file());
}

/// Cualquier usuario puede ejecutar o abrir lo que hay en la carpeta. Eso no impide quitar el servicio: solo
/// queda lo que esté en uso, se dice, y repetir la orden termina.
#[test]
fn regresion_un_programa_en_marcha_no_impide_quitar_el_servicio() {
    struct Running(Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    require_admin();
    let trial = Trial::installed();
    let watching = Command::new(trial.folder.join(CLI_PROGRAM))
        .args(["why", "--watch"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(Running)
        .expect("se lanza");
    let failure = trial.uninstall().expect_err("queda la carpeta");
    assert!(matches!(failure.why, SetupError::Remove(_)), "{failure}");
    assert_eq!(failure.left, [Leftover::Folder(trial.folder.clone())]);
    assert_eq!(sc(&["query", &trial.name]), NO_SUCH_SERVICE);
    let left: Vec<_> = std::fs::read_dir(&trial.folder)
        .expect("se lee")
        .map(|entry| entry.expect("se lee").file_name())
        .collect();
    assert_eq!(left, [CLI_PROGRAM], "solo queda lo que está en uso");
    drop(watching);
    assert!(trial.uninstall().expect("ahora sí"));
    trial.assert_nothing_left();
}

#[test]
fn un_usuario_con_un_archivo_abierto_no_impide_quitarlo() {
    require_admin();
    let trial = Trial::installed();
    let holder = Holder::of(&trial.folder.join(CLI_PROGRAM));
    assert!(holder.got_it, "un usuario puede leer {CLI_PROGRAM}");
    let result = trial.uninstall();
    assert_eq!(sc(&["query", &trial.name]), NO_SUCH_SERVICE);
    if let Err(failure) = result {
        // Si Windows le hiciera caso, se dice y se puede terminar después.
        assert_eq!(failure.left, [Leftover::Folder(trial.folder.clone())]);
        drop(holder);
        assert!(trial.uninstall().expect("ahora sí"));
    }
    trial.assert_nothing_left();
}

/// Con la ventana de Servicios abierta, Windows no termina de borrarlo hasta que se cierra. Se dice, y lo demás
/// se quita igual.
#[test]
fn con_el_servicio_abierto_por_otro_se_dice_y_termina_al_cerrarlo() {
    require_admin();
    let trial = Trial::installed();
    let open = trial.service();
    let failure = trial.uninstall().expect_err("sigue ahí");
    assert!(
        matches!(failure.why, SetupError::Service(ServiceError::BeingDeleted)),
        "{failure}"
    );
    assert_eq!(failure.left, [Leftover::Service(trial.name.clone())]);
    assert!(!trial.folder.exists());
    assert_eq!(open.status().expect("se consulta").state, State::Stopped);
    drop(open);
    trial.assert_nothing_left();
}

/// Lo que dejaría una instalación cortada a la mitad: la carpeta con programas y sin servicio.
#[test]
fn una_instalacion_a_medias_se_puede_quitar() {
    require_admin();
    let trial = Trial::new();
    std::fs::create_dir(&trial.folder).expect("se crea");
    std::fs::copy(built(SERVICE_PROGRAM), trial.program()).expect("se copia");
    let error = why(trial.install());
    assert!(matches!(error, SetupError::FolderExists(_)), "{error:?}");
    assert!(trial.program().is_file(), "lo que ya había no se toca");
    assert!(trial.uninstall().expect("se quita"));
    trial.assert_nothing_left();
}

// --- Lo ajeno no se toca ---

#[test]
fn un_servicio_ajeno_con_ese_nombre_no_se_toca() {
    require_admin();
    let trial = Trial::new();
    let other = r"C:\Windows\System32\svchost.exe -k ajeno";
    let create = ["create", &trial.name, "binPath=", other, "start=", "demand"];
    assert_eq!(sc(&create), 0, "se crea el ajeno");
    let error = why(trial.install());
    assert!(matches!(error, SetupError::AlreadyInstalled), "{error:?}");
    let error = why(trial.uninstall());
    assert!(
        matches!(&error, SetupError::ForeignService { command } if command == other),
        "{error:?}"
    );
    assert_eq!(trial.registry("ImagePath").1, other, "sigue como estaba");
    assert!(!trial.folder.exists());
}

#[test]
fn una_carpeta_ajena_con_ese_nombre_no_se_borra() {
    require_admin();
    let trial = Trial::new();
    std::fs::create_dir(&trial.folder).expect("se crea");
    let theirs = trial.folder.join("datos.txt");
    std::fs::write(&theirs, "de otro").expect("se escribe");
    let error = why(trial.install());
    assert!(matches!(error, SetupError::FolderExists(_)), "{error:?}");
    let error = why(trial.uninstall());
    assert!(matches!(error, SetupError::ForeignFolder(_)), "{error:?}");
    assert_eq!(std::fs::read_to_string(&theirs).expect("sigue"), "de otro");
}

/// Un enlace con el nombre de la carpeta no lleva a borrar lo que hay al otro lado.
#[test]
fn quitarlo_no_sigue_un_enlace() {
    require_admin();
    let trial = Trial::new();
    let target = trial.from.path().join("ajena");
    std::fs::create_dir(&target).expect("se crea");
    std::fs::copy(built(SERVICE_PROGRAM), target.join(SERVICE_PROGRAM)).expect("se copia");
    let link = trial.folder.display().to_string();
    let (made, target_text) = (link.as_str(), target.display().to_string());
    assert_eq!(
        status("cmd", &["/d", "/c", "mklink", "/J", made, &target_text]),
        0
    );
    let error = why(trial.uninstall());
    assert!(matches!(error, SetupError::ForeignFolder(_)), "{error:?}");
    assert!(target.join(SERVICE_PROGRAM).is_file(), "sigue ahí");
    std::fs::remove_dir(&trial.folder).expect("se quita el enlace");
}
