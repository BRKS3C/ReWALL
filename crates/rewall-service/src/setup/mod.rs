//! Instalar ReWALL y quitarlo sin dejar nada: su carpeta de `%ProgramFiles%`, su servicio, la interfaz que
//! arranca con cada sesión, el registro de sus avisos (y los que queden) y el historial que guarda en
//! `%ProgramData%`, y la recogida de eventos de WFP como estaba. Exige administrador.
//!
//! Son para el desarrollo (`rewall service install` y `uninstall`); el instalador llega en la fase 5.
//!
//! Instalar lo hace todo o nada: si algo falla, se borra lo que se hubiera creado, y solo eso. Quitar
//! comprueba antes de tocar nada que lo que va a borrar es de ReWALL, y borra todo lo que puede: cualquier
//! usuario puede tener en marcha un programa de la carpeta, y eso no debe impedir que se quite el servicio.

mod error;

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use rewall_model::identity::{
    INSTALL_FOLDER, SETTINGS_FILE, SETTINGS_NEW_FILE, TOAST_ACTIVATOR, TOAST_AUMID,
};
use rewall_model::{
    Guid, KnownFolder, Lang, ProbeError, ProbeReason, ProbeSubject, SystemProbe as _, WfpReason,
};
use rewall_sys::pipe::UI_PROGRAM;
use rewall_sys::service::{NewService, Service, ServiceError, State, quoted, wait_gone};
use rewall_sys::ui_setup::{
    ToastApp, autostart, clear_toasts, close_running, forget_toast_settings, forget_tray_icon,
    forget_user_settings, register_toasts, remove_autostart, set_autostart, unregister_toasts,
};
use rewall_sys::{FolderOwner, LiveProbe, folder_owner, read_local_file};

pub use error::{Failure, Leftover, SetupError};

use crate::{NAME, SERVICE_PROGRAM, collection, history};

/// La línea de órdenes, que se instala con el servicio.
pub const CLI_PROGRAM: &str = "rewall.exe";

const PROGRAMS: [&str; 3] = [SERVICE_PROGRAM, CLI_PROGRAM, UI_PROGRAM];

/// El logo que Windows enseña en los avisos, que va en la carpeta.
const TOAST_ICON: &str = "rewall-aviso.png";
const TOAST_ICON_BYTES: &[u8] = include_bytes!("../../../../assets/logo/rewall-aviso.png");

/// D7: de los privilegios de LocalSystem, el servicio conserva solo el que tienen todos los procesos
/// (atravesar carpetas). Para WFP no hace falta ninguno: cuenta la cuenta.
const PRIVILEGES: [&str; 1] = ["SeChangeNotifyPrivilege"];

/// El motor de filtrado de Windows, que es quien da WFP.
const DEPENDS_ON: [&str; 1] = ["BFE"];

/// Lo que espera Windows antes de volver a arrancar el servicio si falla. La última vale para las
/// siguientes: si falla siempre, no ocupa el PC.
const RESTART_AFTER: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(5 * 60),
];

/// Un día sin fallos y se vuelve a la primera espera.
const HEALTHY_AFTER: Duration = Duration::from_secs(24 * 60 * 60);

/// Lo que se espera a que el servicio arranque o se pare.
const SERVICE_LIMIT: Duration = Duration::from_secs(30);

/// Lo que se insiste con un archivo ocupado: Windows tarda un poco en soltar el programa de un proceso
/// que acaba de terminar, y un antivirus, en mirar uno nuevo.
const FILE_LIMIT: Duration = Duration::from_secs(5);

/// Un programa de ReWALL no se acerca a esto ni compilado sin optimizar.
const MAX_PROGRAM_BYTES: u64 = 512 * 1024 * 1024;

/// Qué se instala y dónde.
#[derive(Debug, Clone)]
pub struct Setup {
    name: String,
    folder: PathBuf,
    from: PathBuf,
    /// Con qué AUMID y qué activador se registran los avisos.
    toasts: (String, Guid),
}

impl Setup {
    /// ReWALL en este PC, con los programas que hay al lado de este.
    pub fn of_this_pc() -> Result<Self, SetupError> {
        let folder = KnownFolder::ProgramFiles;
        // Del registro y no de la variable de entorno, que la puede cambiar el usuario.
        let programs = LiveProbe
            .known_folder(folder)
            .and_then(|path| {
                path.ok_or(ProbeError {
                    what: ProbeSubject::Folder { folder },
                    reason: ProbeReason::NotFound,
                })
            })
            .map_err(SetupError::ProgramFiles)?;
        let own = std::env::current_exe().map_err(|error| SetupError::Source {
            path: PathBuf::from(CLI_PROGRAM),
            reason: ProbeReason::windows_message(error.to_string()),
        })?;
        let from = own.parent().unwrap_or(&own);
        Ok(Self::new(NAME, &programs.join(INSTALL_FOLDER), from))
    }

    /// Con otro nombre y otra carpeta, para los tests: nunca tocan una instalación real.
    pub fn new(name: &str, folder: &Path, from: &Path) -> Self {
        let toasts = if name == NAME {
            (TOAST_AUMID.to_owned(), TOAST_ACTIVATOR)
        } else {
            // Otra, sacada del nombre: un test no toca la de una instalación de verdad.
            (name.to_owned(), activator_of(name))
        };
        Self {
            name: name.to_owned(),
            folder: folder.to_owned(),
            from: from.to_owned(),
            toasts,
        }
    }

    /// El AUMID y el CLSID del activador de los avisos.
    pub fn toasts(&self) -> (&str, Guid) {
        (&self.toasts.0, self.toasts.1)
    }

    /// Donde se instala.
    pub fn folder(&self) -> &Path {
        &self.folder
    }
}

/// Copia los programas, crea el servicio, lo arranca y deja la interfaz arrancando con la sesión. La
/// descripción del servicio, que enseña Windows, va en `lang`.
pub fn install(setup: &Setup, lang: Lang) -> Result<(), Failure> {
    if Service::open(&setup.name)?.is_some() {
        return Err(SetupError::AlreadyInstalled.into());
    }
    let mut made = Made {
        setup,
        folder: false,
        toasts: false,
        service: None,
        had_history: may_have_history(&setup.name),
    };
    build(&mut made, lang).map_err(|why| Failure {
        why,
        left: made.undo(),
    })
}

/// Lo que ha creado una instalación, para deshacerlo.
struct Made<'a> {
    setup: &'a Setup,
    folder: bool,
    toasts: bool,
    service: Option<Service>,
    /// Ya había un historial, de una instalación anterior, o no se sabe: no lo ha creado esta.
    had_history: bool,
}

fn build(made: &mut Made<'_>, lang: Lang) -> Result<(), SetupError> {
    let setup = made.setup;
    // Se leen todos antes de crear nada.
    let mut programs = Vec::new();
    for name in PROGRAMS {
        let path = setup.from.join(name);
        match read_local_file(&path, MAX_PROGRAM_BYTES) {
            Ok(bytes) => programs.push((setup.folder.join(name), bytes)),
            Err(error) => {
                let reason = error.reason;
                return Err(SetupError::Source { path, reason });
            }
        }
    }

    // `create_dir` falla si ya hay algo con ese nombre. Hereda los permisos de `%ProgramFiles%`: solo
    // escriben los administradores.
    fs::create_dir(&setup.folder).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => SetupError::FolderExists(setup.folder.clone()),
        _ => SetupError::Write {
            path: setup.folder.clone(),
            error,
        },
    })?;
    made.folder = true;
    // La interfaz se queda cogida hasta que el servicio tiene la suya: nadie llega a abrirla en exclusiva (I56).
    let mut held = None;
    for (path, bytes) in programs {
        let ui = path.ends_with(UI_PROGRAM);
        let file = write_new(&path, &bytes).map_err(|error| SetupError::Write { path, error })?;
        if ui {
            held = Some(file);
        }
    }
    let icon = setup.folder.join(TOAST_ICON);
    write_new(&icon, TOAST_ICON_BYTES).map_err(|error| SetupError::Write {
        path: icon.clone(),
        error,
    })?;
    let (aumid, activator) = setup.toasts();
    // Antes de registrar: si se queda a medias, que se deshaga lo que haya.
    made.toasts = true;
    register_toasts(&ToastApp {
        aumid,
        name: NAME,
        activator,
        program: &setup.folder.join(UI_PROGRAM),
        icon: &icon,
    })
    .map_err(SetupError::Toasts)?;

    let program = setup.folder.join(SERVICE_PROGRAM);
    let new = NewService {
        name: &setup.name,
        description: description(lang),
        program: &program,
        depends_on: &DEPENDS_ON,
        privileges: &PRIVILEGES,
        restart_after: &RESTART_AFTER,
        healthy_after: HEALTHY_AFTER,
    };
    let service = made.service.insert(Service::create(&new)?);
    service.configure(&new)?;
    service.start(SERVICE_LIMIT)?;
    drop(held);
    let command = quoted(&setup.folder.join(UI_PROGRAM))?;
    set_autostart(&setup.name, &command).map_err(SetupError::Autostart)?;
    Ok(())
}

fn description(lang: Lang) -> &'static str {
    lang.pick(
        "Explica por qué un programa no tiene internet y qué lo bloquea.",
        "Explains why a program has no internet access and what is blocking it.",
    )
}

/// Un archivo nuevo, entero en el disco al volver, y abierto para leer: mientras se tenga, nadie puede abrirlo
/// en exclusiva.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<File> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    // Antes de soltar el de escritura: así no queda hueco.
    File::open(path)
}

impl Made<'_> {
    /// Borra lo creado y devuelve lo que no se ha podido.
    fn undo(self) -> Vec<Leftover> {
        let mut left = Vec::new();
        if let Some(service) = self.service {
            // Si no se para, se borra igual: desaparece cuando termine.
            let _ = service.stop(SERVICE_LIMIT);
            if collection::restore(&self.setup.name).is_err() {
                left.push(Leftover::Collection);
            }
            let deleted = service.delete().is_ok();
            drop(service);
            if !(deleted && wait_gone(&self.setup.name, FILE_LIMIT).unwrap_or(false)) {
                left.push(Leftover::Service(self.setup.name.clone()));
            }
            // Puede haber llegado a arrancar.
            if !self.had_history
                && let Err((_, Some(folder))) = remove_history(&self.setup.name)
            {
                left.push(Leftover::Folder(folder));
            }
        }
        if self.toasts {
            let (aumid, activator) = self.setup.toasts();
            let program = self.setup.folder.join(UI_PROGRAM);
            if unregister_toasts(aumid, activator, &program).is_err() {
                left.push(Leftover::Toasts);
            }
        }
        if self.folder && remove_folder(&self.setup.folder).is_err() {
            left.push(Leftover::Folder(self.setup.folder.clone()));
        }
        left
    }
}

/// Para y borra el servicio, su carpeta y su historial. `false` si no había nada instalado.
///
/// Si ReWALL se cortó a la mitad de instalarse o de quitarse, también quita lo que quede. Por eso, si algún
/// archivo está en uso, basta con repetirlo.
pub fn uninstall(setup: &Setup) -> Result<bool, Failure> {
    // Primero, sin tocar nada: que sea todo de ReWALL. Y que no lo pida un programa de la propia carpeta, que
    // no se puede borrar a sí mismo.
    if let Some(program) = std::env::current_exe()
        .ok()
        .and_then(|own| program_inside(&setup.folder, &own))
    {
        return Err(SetupError::OwnProgram { program }.into());
    }
    let service = Service::open(&setup.name)?;
    if let Some(service) = &service {
        let command = service.command()?;
        let ours = quoted(&setup.folder.join(SERVICE_PROGRAM))?;
        if !runs(&command, &ours) {
            return Err(SetupError::ForeignService { command }.into());
        }
    }
    let has_folder = has_folder(&setup.folder, service.is_some())?;
    let mut found = service.is_some() || has_folder;

    let mut problem = None;
    let mut left = Vec::new();
    // Antes que nada, que no vuelva a arrancar la interfaz y cerrar la que esté en marcha. Que algo falle aquí
    // no impide quitar lo demás.
    let ui = setup.folder.join(UI_PROGRAM);
    match remove_ui(&setup.name, &ui) {
        Ok(removed) => found |= removed,
        Err(reason) => {
            problem = Some(SetupError::Autostart(reason));
        }
    }
    // Con la interfaz cerrada, nadie vuelve a escribir sus ajustes.
    match forget_user_settings(&setup.name, &[SETTINGS_FILE, SETTINGS_NEW_FILE]) {
        Ok(removed) => found |= removed,
        Err(reason) => {
            problem.get_or_insert(SetupError::Settings(reason));
        }
    }
    // Con la interfaz cerrada, sus avisos ya no vuelven.
    match remove_toasts(setup, &ui) {
        Ok(removed) => found |= removed,
        Err(reason) => {
            problem.get_or_insert(SetupError::Toasts(reason));
            left.push(Leftover::Toasts);
        }
    }
    if let Some(service) = service {
        if let Err(reason) = remove_service(&service, &setup.name)? {
            problem.get_or_insert(SetupError::Collection(reason));
            left.push(Leftover::Collection);
        }
        drop(service);
        let still_there = match wait_gone(&setup.name, FILE_LIMIT) {
            Ok(true) => None,
            Ok(false) => Some(ServiceError::BeingDeleted),
            Err(error) => Some(error),
        };
        if let Some(error) = still_there {
            problem.get_or_insert(error.into());
            left.push(Leftover::Service(setup.name.clone()));
        }
    }
    if has_folder && let Err(error) = remove_folder(&setup.folder) {
        problem.get_or_insert(SetupError::Remove(error));
        left.push(Leftover::Folder(setup.folder.clone()));
    }
    // Lo tenía abierto el servicio, que ya no está.
    match remove_history(&setup.name) {
        Ok(removed) => found |= removed,
        Err((reason, folder)) => {
            problem.get_or_insert(SetupError::History(reason));
            left.extend(folder.map(Leftover::Folder));
        }
    }
    match problem {
        Some(why) => Err(Failure { why, left }),
        None => Ok(found),
    }
}

/// Quita el arranque de la interfaz, si es el suyo, la cierra y borra lo que Windows apuntó de su icono.
/// `true` si arrancaba o estaba en marcha.
fn remove_ui(name: &str, ui: &Path) -> Result<bool, ProbeReason> {
    let ours = quoted(ui).map_err(|_| ProbeReason::BadPathElement)?;
    let starts = autostart(name)?.is_some_and(|command| command.eq_ignore_ascii_case(&ours));
    if starts {
        remove_autostart(name)?;
    }
    let closed = close_running(ui, SERVICE_LIMIT)?;
    forget_tray_icon(ui)?;
    Ok(starts || closed > 0)
}

/// Borra los avisos que queden de este usuario (los demás los borra su interfaz al cerrarse), su
/// registro y lo que Windows apuntó de ellos. `true` si estaban registrados.
fn remove_toasts(setup: &Setup, ui: &Path) -> Result<bool, ProbeReason> {
    let (aumid, activator) = setup.toasts();
    // Que no se puedan borrar no impide quitar el registro.
    let cleared = clear_toasts(aumid);
    let removed = unregister_toasts(aumid, activator, ui)?;
    forget_toast_settings(aumid)?;
    // Sin nada registrado no hay nada que haya podido enseñar.
    if removed {
        cleared?;
    }
    Ok(removed)
}

/// El CLSID de una instalación que no es la de verdad (FNV-1a de su nombre).
fn activator_of(name: &str) -> Guid {
    let hash = name.bytes().fold(
        0x6c62_272e_07bb_0142_62b8_2175_6295_c58d_u128,
        |hash, byte| {
            (hash ^ u128::from(byte)).wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b)
        },
    );
    Guid::from_u128(hash)
}

/// ¿Ejecuta `command` el programa `ours` (entre comillas), con argumentos o sin ellos?
fn runs(command: &str, ours: &str) -> bool {
    let command = command.trim_start();
    command
        .get(..ours.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(ours))
        && command
            .get(ours.len()..)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// El nombre de `program`, si está dentro de `folder`.
fn program_inside(folder: &Path, program: &Path) -> Option<String> {
    let inside = program.parent()?.as_os_str().eq_ignore_ascii_case(folder);
    let name = program.file_name()?.to_string_lossy();
    inside.then(|| name.into_owned())
}

/// ¿Está la carpeta de ReWALL? Es suya si la usa su servicio y, si no lo hay, si tiene alguno de sus programas o
/// el logo de sus avisos, que puede ser lo único que no se dejó borrar (F-ad527ec911), o está vacía, que es lo que
/// deja una instalación o una desinstalación cortada. Un enlace no lo es: lo de ReWALL es una carpeta.
fn has_folder(folder: &Path, used_by_service: bool) -> Result<bool, SetupError> {
    let foreign = || SetupError::ForeignFolder(folder.to_owned());
    let kind = match fs::symlink_metadata(folder) {
        Ok(data) => data.file_type(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(SetupError::Remove(error)),
    };
    if !kind.is_dir() || kind.is_symlink() {
        return Err(foreign());
    }
    let empty = || fs::read_dir(folder).is_ok_and(|mut entries| entries.next().is_none());
    let mut files = PROGRAMS.iter().chain([&TOAST_ICON]);
    let mut has_own = || files.any(|name| folder.join(name).is_file());
    if used_by_service || has_own() || empty() {
        Ok(true)
    } else {
        Err(foreign())
    }
}

/// Borra el historial del servicio, que ya no está. `false` si no había.
fn remove_history(service: &str) -> Result<bool, (ProbeReason, Option<PathBuf>)> {
    let folder = history::folder_of(service).map_err(|reason| (reason, None))?;
    history::remove(&folder, |attempt| insist(FILE_LIMIT, attempt))
        .map_err(|reason| (reason, Some(folder)))
}

/// Si puede que haya un historial de una instalación anterior.
fn may_have_history(service: &str) -> bool {
    let folder = history::folder_of(service);
    !matches!(
        folder.and_then(|path| folder_owner(&path)),
        Ok(FolderOwner::Missing)
    )
}

/// Para el servicio y lo borra. Si no se puede borrar, lo deja como estaba.
///
/// Entre medias, parado y con su clave del registro todavía, deja la recogida de eventos de WFP como la
/// encontró. Que eso falle no impide borrarlo: se devuelve aparte.
fn remove_service(service: &Service, name: &str) -> Result<Result<(), WfpReason>, SetupError> {
    let was_running = service.status()?.state != State::Stopped;
    service.stop(SERVICE_LIMIT)?;
    let restored = collection::restore(name);
    match service.delete() {
        Ok(()) => Ok(restored),
        Err(error) => {
            if was_running {
                let _ = service.start(SERVICE_LIMIT);
            }
            Err(error.into())
        }
    }
}

/// Borra la carpeta con lo que tenga, sin seguir enlaces. Si algo no se deja, borra todo lo demás.
fn remove_folder(folder: &Path) -> io::Result<()> {
    insist(FILE_LIMIT, || {
        let mut failed = None;
        for entry in fs::read_dir(folder)? {
            let entry = entry?;
            let removed = if entry.file_type()?.is_dir() {
                fs::remove_dir_all(entry.path())
            } else {
                fs::remove_file(entry.path())
            };
            if let Err(error) = removed {
                failed = Some(error);
            }
        }
        match failed {
            Some(error) => Err(error),
            None => fs::remove_dir(folder),
        }
    })
}

/// Repite `attempt` hasta que salga bien o pase `limit`; entonces, su último error.
fn insist<T>(limit: Duration, mut attempt: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + limit;
    loop {
        match attempt() {
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-76ce55b268: desde que se escribe, y mientras se tenga lo que devuelve, nadie puede abrirlo en
    /// exclusiva. Así llega cogida la interfaz hasta que la coge el servicio.
    #[test]
    fn un_programa_recien_escrito_no_se_puede_acaparar() {
        use std::os::windows::fs::OpenOptionsExt as _;

        let folder =
            std::env::temp_dir().join(format!("ReWALL-test-escrito-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join(UI_PROGRAM);
        let exclusive = || OpenOptions::new().read(true).share_mode(0).open(&path);
        let held = write_new(&path, b"interfaz").unwrap();
        let taken = exclusive().is_ok();
        drop(held);
        let free = exclusive().is_ok();
        fs::remove_dir_all(&folder).unwrap();
        assert!(!taken, "se ha podido acaparar");
        assert!(free);
    }

    #[test]
    fn solo_es_nuestro_el_servicio_que_ejecuta_nuestro_programa() {
        let ours = quoted(Path::new(r"C:\Program Files\ReWALL\rewall-service.exe")).unwrap();
        for yes in [
            r#""C:\Program Files\ReWALL\rewall-service.exe""#,
            r#""c:\program files\rewall\REWALL-SERVICE.EXE""#,
            r#""C:\Program Files\ReWALL\rewall-service.exe" --algo"#,
        ] {
            assert!(runs(yes, &ours), "{yes}");
        }
        for no in [
            "",
            r"C:\Program Files\ReWALL\rewall-service.exe",
            r#""C:\Program Files\ReWALL\rewall-service.exe"x"#,
            r#""C:\Program Files\ReWALL2\rewall-service.exe""#,
            r#""C:\Program Files\ReWALL\otro.exe" "C:\Program Files\ReWALL\rewall-service.exe""#,
            "ñññññññññññññññññññññññññññññññññññññññññññññññ",
        ] {
            assert!(!runs(no, &ours), "{no}");
        }
    }

    #[test]
    fn un_programa_de_la_carpeta_no_la_puede_quitar() {
        let folder = Path::new(r"C:\Program Files\ReWALL");
        let name = |path: &str| program_inside(folder, Path::new(path));
        assert_eq!(
            name(r"c:\program files\rewall\rewall.exe").as_deref(),
            Some("rewall.exe")
        );
        assert_eq!(name(r"C:\Program Files\ReWALL-otro\rewall.exe"), None);
        assert_eq!(name(r"C:\ReWALL\target\debug\rewall.exe"), None);
    }

    #[test]
    fn una_instalacion_de_prueba_no_usa_el_registro_de_la_de_verdad() {
        let test = Setup::new("ReWALL-test-1", Path::new(r"C:\x"), Path::new(r"C:\y"));
        let other = Setup::new("ReWALL-test-2", Path::new(r"C:\x"), Path::new(r"C:\y"));
        let (aumid, activator) = test.toasts();
        assert_eq!(aumid, "ReWALL-test-1");
        assert_ne!(activator, TOAST_ACTIVATOR);
        assert_ne!(activator, other.toasts().1);
        let real = Setup::new(NAME, Path::new(r"C:\x"), Path::new(r"C:\y"));
        assert_eq!(real.toasts(), (TOAST_AUMID, TOAST_ACTIVATOR));
    }

    /// Los ajustes de la interfaz van en una carpeta con el nombre de la instalación: la de verdad, la misma
    /// en la que ella los guarda.
    #[test]
    fn la_carpeta_de_ajustes_es_la_de_la_interfaz() {
        assert_eq!(NAME, rewall_model::identity::SETTINGS_FOLDER);
    }

    #[test]
    fn las_esperas_son_crecientes() {
        assert!(RESTART_AFTER.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn el_de_este_pc_va_a_program_files() {
        let setup = Setup::of_this_pc().unwrap();
        assert_eq!(setup.name, "ReWALL");
        assert!(setup.folder().ends_with(r"Program Files\ReWALL"));
    }

    /// F-ad527ec911: el logo de los avisos, abierto por otro, puede ser lo único que quede al desinstalar. La
    /// carpeta sigue siendo de ReWALL, y repetir la orden la termina.
    #[test]
    fn la_carpeta_con_solo_el_logo_sigue_siendo_de_rewall() {
        let folder = std::env::temp_dir().join(format!("ReWALL-logo-{}", std::process::id()));
        fs::create_dir(&folder).expect("se crea");
        fs::write(folder.join(TOAST_ICON), b"x").expect("se escribe");
        assert!(matches!(has_folder(&folder, false), Ok(true)));
        fs::write(folder.join("de-otro.txt"), b"x").expect("se escribe");
        fs::remove_file(folder.join(TOAST_ICON)).expect("se quita");
        assert!(matches!(
            has_folder(&folder, false),
            Err(SetupError::ForeignFolder(_))
        ));
        fs::remove_dir_all(&folder).expect("se limpia");
    }

    #[test]
    fn insiste_hasta_que_sale_o_se_acaba_el_tiempo() {
        let mut attempts = 0;
        let result = insist(Duration::from_secs(20), || {
            attempts += 1;
            if attempts < 3 {
                Err(io::Error::other("ocupado"))
            } else {
                Ok(attempts)
            }
        });
        assert_eq!(result.unwrap(), 3);
        let failed: io::Result<()> = insist(Duration::ZERO, || Err(io::Error::other("ocupado")));
        assert!(failed.is_err());
    }
}
