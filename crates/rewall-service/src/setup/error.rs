//! Por qué no se pudo instalar o quitar, y qué quedó.

use std::path::PathBuf;
use std::{fmt, io};

use rewall_model::{Lang, ProbeError, ProbeReason, WfpReason, tr};
use rewall_sys::service::ServiceError;

/// Algo falló. Lo que ya se había hecho está deshecho, salvo lo que diga `left`.
#[derive(Debug)]
pub struct Failure {
    pub why: SetupError,
    pub left: Vec<Leftover>,
}

/// Algo de ReWALL que no se pudo borrar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Leftover {
    Service(String),
    Folder(PathBuf),
    /// La recogida de eventos de WFP, que estaba apagada antes de instalar ReWALL.
    Collection,
    /// El registro de los avisos, o los que queden.
    Toasts,
}

#[derive(Debug)]
pub enum SetupError {
    /// No se sabe dónde está `%ProgramFiles%`.
    ProgramFiles(ProbeError),
    /// Ya hay un servicio con el nombre de ReWALL, suyo o de otro.
    AlreadyInstalled,
    /// La carpeta ya está, sin el servicio.
    FolderExists(PathBuf),
    /// No se puede leer un programa de los que se instalan.
    Source {
        path: PathBuf,
        reason: ProbeReason,
    },
    /// No se puede crear la carpeta o uno de sus archivos.
    Write {
        path: PathBuf,
        error: io::Error,
    },
    Service(ServiceError),
    /// El servicio con el nombre de ReWALL ejecuta otra cosa.
    ForeignService {
        command: String,
    },
    /// La carpeta con el nombre de ReWALL no es la suya.
    ForeignFolder(PathBuf),
    /// La orden la da un programa de la carpeta que hay que borrar.
    OwnProgram {
        program: String,
    },
    /// No se pudo borrar la carpeta, o no entera.
    Remove(io::Error),
    /// No se pudo borrar el historial, o no entero.
    History(ProbeReason),
    /// No se pudo apagar la recogida de eventos de WFP, que encendió ReWALL.
    Collection(WfpReason),
    /// No se pudo dejar la interfaz arrancando con la sesión, o quitarla.
    Autostart(ProbeReason),
    /// No se pudieron registrar los avisos, o quitarlos.
    Toasts(ProbeReason),
    /// No se pudieron buscar los ajustes de los usuarios para quitarlos.
    Settings(ProbeReason),
}

impl SetupError {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::ProgramFiles(error) => error.text(lang),
            Self::AlreadyInstalled => lang
                .pick(
                    "ya hay un servicio con el nombre de ReWALL. Para instalarlo de nuevo, antes: \
                     rewall service uninstall",
                    "there is already a service named ReWALL. To install it again, first run: \
                     rewall service uninstall",
                )
                .to_owned(),
            Self::FolderExists(path) => {
                let path = path.display();
                tr!(
                    lang,
                    "ya existe {path}. Si es de una instalación anterior de ReWALL, la quita: \
                     rewall service uninstall",
                    "{path} already exists. If it is from a previous ReWALL installation, this \
                     removes it: rewall service uninstall"
                )
            }
            Self::Source { path, reason } => {
                let (path, reason) = (path.display(), reason.text(lang));
                tr!(
                    lang,
                    "no se pudo leer {path}, que hay que instalar: {reason}",
                    "could not read {path}, which has to be installed: {reason}"
                )
            }
            Self::Write { path, error } => {
                let path = path.display();
                tr!(
                    lang,
                    "no se pudo crear {path}: {error}",
                    "could not create {path}: {error}"
                )
            }
            Self::Service(error) => error.text(lang),
            Self::ForeignService { command } => tr!(
                lang,
                "el servicio que se llama ReWALL no es el de ReWALL, y no se toca: ejecuta {command}",
                "the service named ReWALL is not the one from ReWALL, so it is left alone: it runs \
                 {command}"
            ),
            Self::ForeignFolder(path) => {
                let path = path.display();
                tr!(
                    lang,
                    "{path} no es una carpeta de ReWALL, y no se toca",
                    "{path} is not a ReWALL folder, so it is left alone"
                )
            }
            Self::OwnProgram { program } => tr!(
                lang,
                "este {program} está en la carpeta que hay que borrar: repite la orden con un {program} \
                 de otra carpeta",
                "this {program} is in the folder that has to be deleted: repeat the command with a \
                 {program} from another folder"
            ),
            Self::Remove(error) => tr!(
                lang,
                "no se pudo borrar toda la carpeta de ReWALL: {error}. Cierra los programas que se \
                 ejecuten desde ella y repite la orden",
                "could not delete the whole ReWALL folder: {error}. Close the programs that run from \
                 it and repeat the command"
            ),
            Self::History(reason) => {
                let reason = reason.text(lang);
                tr!(
                    lang,
                    "no se pudo borrar el historial de bloqueos: {reason}",
                    "could not delete the block history: {reason}"
                )
            }
            Self::Autostart(reason) => {
                let reason = reason.text(lang);
                tr!(
                    lang,
                    "no se pudo cambiar el arranque del icono de ReWALL: {reason}",
                    "could not change the startup of the ReWALL icon: {reason}"
                )
            }
            Self::Toasts(reason) => {
                let reason = reason.text(lang);
                tr!(
                    lang,
                    "no se pudieron registrar o quitar los avisos de ReWALL: {reason}",
                    "could not register or remove the ReWALL notifications: {reason}"
                )
            }
            Self::Settings(reason) => {
                let reason = reason.text(lang);
                tr!(
                    lang,
                    "no se pudieron quitar los ajustes de ReWALL de los usuarios: {reason}",
                    "could not remove the ReWALL settings of the users: {reason}"
                )
            }
            Self::Collection(reason) => {
                let reason = reason.text(lang);
                tr!(
                    lang,
                    "no se pudo apagar la recogida de eventos de WFP, que encendió ReWALL: {reason}",
                    "could not turn off WFP event collection, which ReWALL turned on: {reason}"
                )
            }
        }
    }
}

impl Failure {
    /// Como [`SetupError::text`], con lo que queda por borrar.
    pub fn text(&self, lang: Lang) -> String {
        let mut text = self.why.text(lang);
        for left in &self.left {
            text.push_str(&match left {
                Leftover::Service(name) => tr!(
                    lang,
                    ". Queda por borrar el servicio {name}",
                    ". The {name} service is still there"
                ),
                Leftover::Folder(path) => {
                    let path = path.display();
                    tr!(lang, ". Queda por borrar {path}", ". {path} is still there")
                }
                Leftover::Toasts => lang
                    .pick(
                        ". Puede quedar algo de los avisos de ReWALL en el registro o en el centro \
                         de notificaciones",
                        ". Something of the ReWALL notifications may remain in the registry or in \
                         the notification center",
                    )
                    .to_owned(),
                Leftover::Collection => lang
                    .pick(
                        ". La recogida de eventos de WFP sigue encendida. Para apagarla: \
                         netsh wfp set options netevents=off",
                        ". WFP event collection is still on. To turn it off: \
                         netsh wfp set options netevents=off",
                    )
                    .to_owned(),
            });
        }
        text
    }
}

/// En español, para los tests y el desarrollo; al usuario se le enseña `text`.
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

impl std::error::Error for Failure {}

impl From<SetupError> for Failure {
    fn from(why: SetupError) -> Self {
        Self {
            why,
            left: Vec::new(),
        }
    }
}

impl From<ServiceError> for SetupError {
    fn from(error: ServiceError) -> Self {
        match error {
            ServiceError::AlreadyExists => Self::AlreadyInstalled,
            error => Self::Service(error),
        }
    }
}

impl From<ServiceError> for Failure {
    fn from(error: ServiceError) -> Self {
        SetupError::from(error).into()
    }
}
