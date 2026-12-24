//! ¿Es el cliente la interfaz de ReWALL? Lo que decide quién puede pedir un cambio (R30). Ante la
//! duda, no.

use std::marker::PhantomData;
use std::mem::size_of;
use std::os::windows::io::OwnedHandle;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};
use std::thread;
use std::time::Duration;

use rewall_model::{ProbeError, ProbeReason, ProbeSubject, Signature};
use windows::Win32::Storage::FileSystem::{
    FILE_GENERIC_READ, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FileIdInfo,
    GetFileInformationByHandleEx, VOLUME_NAME_DOS,
};
use windows::Win32::System::RemoteDesktop::{
    WTS_CONNECTSTATE_CLASS, WTSActive, WTSConnectState, WTSFreeMemory, WTSQuerySessionInformationW,
};
use windows::core::PWSTR;

use super::error::NotUi;
use super::peer::Peer;
use crate::files::{self, LocalPath, OpenError, OpenedPath, Want, final_path_name, probe_error};
use crate::short;
use crate::signature::{self, Verified};

/// El programa de la interfaz, dentro de la carpeta de instalación.
pub const UI_PROGRAM: &str = "rewall-ui.exe";

/// La sesión de los servicios: ahí nunca hay un usuario.
const SERVICES_SESSION: u32 = 0;

/// Cada cuánto se vuelve a intentar abrir la interfaz si no se ha podido: poco, para que quien la
/// acapara no llegue a hacerlo otra vez.
const RETRY: Duration = Duration::from_millis(250);

/// Dónde está instalado ReWALL y cómo está firmado.
#[derive(Debug)]
pub struct Installation {
    ui: PathBuf,
    /// La interfaz, abierta para leer mientras viva esto. La puede leer cualquier usuario, y quien la
    /// abriera sin compartirla no se la dejaría abrir a nadie más: ni a [`Peer::verify_ui`] ni a Windows,
    /// para arrancarla. Con un lector ya dentro, Windows no le deja. No impide renombrarla ni borrarla.
    ///
    /// Vacía mientras no se pueda abrir (no está, o la tienen en exclusiva): se sigue intentando.
    held: Arc<OnceLock<OwnedHandle>>,
    /// La firma de este programa, que es la que tiene que llevar la interfaz.
    own: Verified,
}

impl Installation {
    /// La de este programa: su carpeta, que es donde está también la interfaz. En una instalación de
    /// verdad es `%ProgramFiles%\ReWALL`, donde solo escriben los administradores.
    pub fn of_this_program() -> Result<Self, ProbeError> {
        let program = this_program()?;
        let folder = program.parent().ok_or_else(|| ProbeError {
            what: identity_of(&program),
            reason: ProbeReason::BadPathElement,
        })?;
        Self::new(folder, &program)
    }

    /// Otra carpeta, para los tests. La interfaz tiene que estar firmada (o sin firmar) como el test.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(folder: &Path) -> Result<Self, ProbeError> {
        Self::new(folder, &this_program()?)
    }

    pub(super) fn new(folder: &Path, program: &Path) -> Result<Self, ProbeError> {
        let what = identity_of(program);
        let local = LocalPath::new(program, &what)?;
        let opened = local
            .open_no_follow(FILE_GENERIC_READ, Want::File)
            .map_err(|error| probe_error(what, error))?;
        let ui = folder.join(UI_PROGRAM);
        let held = Arc::new(OnceLock::new());
        match open_to_hold(&ui) {
            Some(file) => {
                let _ = held.set(file);
            }
            None => keep_trying(ui.clone(), Arc::downgrade(&held)),
        }
        Ok(Self {
            ui,
            held,
            own: signature::verify_file(local.as_pcwstr(), opened.file()),
        })
    }

    /// Para saber si la interfaz está cogida, sin retenerla.
    pub fn ui_hold(&self) -> UiHold {
        UiHold(Arc::downgrade(&self.held))
    }
}

/// Si una [`Installation`] tiene abierta la interfaz.
#[derive(Debug, Clone)]
pub struct UiHold(Weak<OnceLock<OwnedHandle>>);

impl UiHold {
    /// `false` si no se ha podido abrir (todavía), o si ya no hay instalación.
    pub fn is_held(&self) -> bool {
        self.0.upgrade().is_some_and(|held| held.get().is_some())
    }
}

fn open_to_hold(ui: &Path) -> Option<OwnedHandle> {
    LocalPath::new(ui, &ProbeSubject::AnyIdentity)
        .ok()
        .and_then(|ui| ui.open_no_follow(FILE_GENERIC_READ, Want::File).ok())
        .map(OpenedPath::into_file)
}

/// Sigue intentando abrir `ui` hasta que lo consigue o se suelta la instalación. Si no se puede crear el
/// hilo, se queda sin coger, y así se dice.
fn keep_trying(ui: PathBuf, held: Weak<OnceLock<OwnedHandle>>) {
    let _ = thread::Builder::new().name("ui".to_owned()).spawn(move || {
        loop {
            thread::sleep(RETRY);
            let Some(held) = held.upgrade() else {
                return;
            };
            if let Some(file) = open_to_hold(&ui) {
                let _ = held.set(file);
                return;
            }
        }
    });
}

fn this_program() -> Result<PathBuf, ProbeError> {
    std::env::current_exe().map_err(|error| ProbeError {
        what: ProbeSubject::AnyIdentity,
        reason: ProbeReason::windows_message(error.to_string()),
    })
}

fn identity_of(program: &Path) -> ProbeSubject {
    ProbeSubject::Identity {
        path: short(&program.to_string_lossy()),
    }
}

/// La prueba de que el cliente de una conexión era la interfaz de ReWALL, en la sesión activa, al
/// comprobarlo. Solo la da [`Peer::verify_ui`].
///
/// Vale para esa conexión y para el cambio que se está atendiendo: no se guarda, porque la sesión
/// puede dejar de ser la activa. Mientras exista, la conexión no se puede usar para leer otro.
///
/// ```compile_fail,E0423
/// let _ = rewall_sys::pipe::VerifiedUi(std::marker::PhantomData);
/// ```
#[derive(Debug)]
pub struct VerifiedUi<'a>(PhantomData<&'a Peer>);

impl rewall_ipc::VerifiedClient for VerifiedUi<'_> {}

impl Peer {
    /// Comprueba que el cliente es la interfaz instalada de ReWALL:
    ///
    /// 1. Su sesión está activa (en la pantalla del PC o por Escritorio remoto).
    /// 2. Su ejecutable es **el mismo archivo** que el `rewall-ui.exe` de la carpeta de instalación, y
    ///    está ahí. Los dos se abren sin seguir enlaces y se comparan por su número de archivo y por su
    ///    ruta final: una copia es otro archivo, y un enlace duro es el mismo pero en otra carpeta,
    ///    donde Windows cargaría las DLL que dejara su dueño.
    ///
    ///    Lanzada por un enlace simbólico o una *junction* sí vale: es la interfaz instalada. Que no
    ///    cargue DLL de la carpeta del enlace es cosa suya.
    /// 3. Está firmado como el servicio; si el servicio no lleva firma, él tampoco.
    /// 4. El proceso sigue en marcha.
    pub fn verify_ui(&self, installation: &Installation) -> Result<VerifiedUi<'_>, NotUi> {
        if !is_active_session(self.session()) {
            return Err(NotUi::SessionNotActive);
        }
        let what = identity_of(&installation.ui);
        let unknown = |error| NotUi::Unknown(probe_error(what.clone(), error));
        // Sin que nadie lo pueda escribir hasta que se termine de comprobar.
        let ui_path = LocalPath::new(&installation.ui, &what).map_err(NotUi::Unknown)?;
        let ui = ui_path
            .open_no_follow(FILE_GENERIC_READ, Want::File)
            .map_err(unknown)?;
        // El otro lo elige el cliente: si no se puede abrir así, no es el nuestro.
        let client = LocalPath::new(self.program(), &ProbeSubject::AnyIdentity)
            .map_err(|_| NotUi::OtherProgram)?
            .open_no_follow(FILE_READ_ATTRIBUTES, Want::File)
            .map_err(|_| NotUi::OtherProgram)?;
        if location(ui.file()).map_err(unknown)?
            != location(client.file()).map_err(|_| NotUi::OtherProgram)?
        {
            return Err(NotUi::OtherProgram);
        }
        let theirs = signature::verify_file(ui_path.as_pcwstr(), ui.file());
        if !same_signature(&installation.own, &theirs) {
            return Err(NotUi::Signature);
        }
        if !self.is_alive() {
            return Err(NotUi::Exited);
        }
        Ok(VerifiedUi(PhantomData))
    }
}

/// Qué archivo es y dónde está.
#[derive(Debug, PartialEq, Eq)]
struct Location {
    id: FILE_ID_INFO,
    /// Con los nombres largos y las mayúsculas de verdad.
    path: String,
}

fn location(file: &files::OwnedHandle) -> Result<Location, OpenError> {
    let mut id = FILE_ID_INFO::default();
    // SAFETY: el handle es válido mientras viva `file`; `id` es nuestro y se pasa su tamaño.
    unsafe {
        GetFileInformationByHandleEx(
            file.raw(),
            FileIdInfo,
            (&raw mut id).cast(),
            u32::try_from(size_of::<FILE_ID_INFO>()).unwrap_or(0),
        )
    }
    .map_err(|error| OpenError::from_windows(&error))?;
    let path = final_path_name(file, VOLUME_NAME_DOS).ok_or(OpenError::BadName)?;
    Ok(Location { id, path })
}

/// ¿Están los dos sin firmar, o firmados y del mismo firmante?
fn same_signature(own: &Verified, theirs: &Verified) -> bool {
    match (&own.signature, &theirs.signature) {
        (Signature::Unsigned { .. }, Signature::Unsigned { .. }) => true,
        (Signature::Valid { .. }, Signature::Valid { .. }) => {
            own.signer.is_some() && own.signer == theirs.signer
        }
        _ => false,
    }
}

/// ¿Hay alguien usando esa sesión? Si no se sabe, no.
fn is_active_session(session: u32) -> bool {
    if session == SERVICES_SESSION {
        return false;
    }
    let mut state = PWSTR::null();
    let mut bytes = 0u32;
    // SAFETY: este equipo y dos salidas válidas. Con `WTSConnectState`, `state` no es un texto, sino un
    // puntero a un WTS_CONNECTSTATE_CLASS que reserva Windows.
    let asked = unsafe {
        WTSQuerySessionInformationW(None, session, WTSConnectState, &mut state, &mut bytes)
    };
    if asked.is_err() || state.is_null() {
        return false;
    }
    let fits = usize::try_from(bytes).is_ok_and(|n| n >= size_of::<WTS_CONNECTSTATE_CLASS>());
    // SAFETY: no es nulo y, si `fits`, apunta a un WTS_CONNECTSTATE_CLASS (un número) entero; se lee sin
    // suponer su alineación.
    let active =
        fits && unsafe { state.0.cast::<WTS_CONNECTSTATE_CLASS>().read_unaligned() } == WTSActive;
    // SAFETY: lo reservó `WTSQuerySessionInformationW`, que pide liberarlo así, y no se usa más.
    unsafe { WTSFreeMemory(state.0.cast()) };
    active
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(name: &str) -> Verified {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let path = PathBuf::from(windows).join("System32").join(name);
        let local = LocalPath::new(&path, &ProbeSubject::AnyIdentity).expect("ruta local");
        let opened = local
            .open_no_follow(FILE_GENERIC_READ, Want::File)
            .expect("se abre");
        signature::verify_file(local.as_pcwstr(), opened.file())
    }

    fn unsigned() -> Verified {
        Verified {
            signature: Signature::Unsigned {
                catalog_checked: true,
            },
            signer: None,
        }
    }

    #[test]
    fn la_interfaz_va_firmada_como_el_servicio() {
        let (cmd, where_exe) = (signed("cmd.exe"), signed("where.exe"));
        assert!(matches!(cmd.signature, Signature::Valid { .. }), "{cmd:?}");
        assert!(same_signature(&cmd, &where_exe));
        assert!(same_signature(&unsigned(), &unsigned()));
        // Uno firmado y otro no: no son de la misma versión de ReWALL.
        assert!(!same_signature(&cmd, &unsigned()));
        assert!(!same_signature(&unsigned(), &cmd));
    }

    #[test]
    fn una_firma_que_no_se_sabe_de_quien_es_no_vale() {
        let nameless = || Verified {
            signer: None,
            ..signed("cmd.exe")
        };
        assert!(!same_signature(&nameless(), &nameless()));
    }

    #[test]
    fn solo_vale_una_sesion_activa() {
        // La de los servicios nunca lo está, y esta otra no existe.
        assert!(!is_active_session(0));
        assert!(!is_active_session(u32::MAX - 1));
    }
}
