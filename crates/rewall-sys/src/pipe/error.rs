//! Por qué no se pudo crear el pipe, conectar con él o dar por bueno a un cliente.
//!
//! `Display` va en español, para los tests y el desarrollo; al usuario se le enseña `text`.

use std::{fmt, io};

use rewall_model::{Lang, ProbeError, tr};

/// El servidor no pudo crear el pipe.
#[derive(Debug)]
pub enum ServerError {
    /// Ya hay un pipe con ese nombre: otro ReWALL en marcha o un programa que se hace pasar por él.
    NameTaken,
    Io(io::Error),
}

impl ServerError {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::NameTaken => lang
                .pick(
                    "otro programa ya usa el pipe de ReWALL",
                    "another program is already using the ReWALL pipe",
                )
                .to_owned(),
            Self::Io(error) => tr!(
                lang,
                "no se pudo crear el pipe de ReWALL: {error}",
                "the ReWALL pipe could not be created: {error}"
            ),
        }
    }
}

/// El cliente no pudo conectar con el servicio.
#[derive(Debug)]
pub enum ConnectError {
    /// No hay ningún pipe con ese nombre.
    NotRunning,
    /// Todas las conexiones están ocupadas.
    Busy,
    /// Este usuario no puede usarlo: no ha iniciado sesión en el PC.
    AccessDenied,
    /// Lo ha creado otro programa.
    NotTheService,
    /// No se pudo saber quién lo ha creado.
    Unverified(ProbeError),
    Io(io::Error),
}

impl ConnectError {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match self {
            Self::NotRunning => fixed(
                "el servicio de ReWALL no está en marcha",
                "the ReWALL service is not running",
            ),
            Self::Busy => fixed(
                "el servicio de ReWALL está ocupado: vuelve a probar en unos segundos",
                "the ReWALL service is busy: try again in a few seconds",
            ),
            Self::AccessDenied => fixed(
                "Windows no deja que este usuario hable con el servicio de ReWALL",
                "Windows does not let this user talk to the ReWALL service",
            ),
            Self::NotTheService => fixed(
                "quien contesta no es el servicio de ReWALL, sino otro programa que usa su nombre",
                "what answers is not the ReWALL service, but another program using its name",
            ),
            Self::Unverified(error) => {
                let error = error.text(lang);
                tr!(
                    lang,
                    "no se sabe si quien contesta es el servicio de ReWALL: {error}",
                    "it is not known whether what answers is the ReWALL service: {error}"
                )
            }
            Self::Io(error) => tr!(
                lang,
                "no se pudo conectar con el servicio de ReWALL: {error}",
                "could not connect to the ReWALL service: {error}"
            ),
        }
    }
}

/// Por qué un cliente no puede pedir cambios. Es para el registro del servicio: al cliente solo se le
/// dice que no (`rewall_ipc::Refusal::NotAllowed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotUi {
    /// Su sesión no es la que está usando alguien: está desconectada o es la de los servicios.
    SessionNotActive,
    /// Es otro programa, aunque se llame igual o sea una copia.
    OtherProgram,
    /// No está firmado como el servicio.
    Signature,
    /// El proceso que conectó ya ha terminado.
    Exited,
    /// No se pudo comprobar.
    Unknown(ProbeError),
}

impl NotUi {
    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match self {
            Self::SessionNotActive => fixed(
                "su sesión de Windows no está activa",
                "its Windows session is not active",
            ),
            Self::OtherProgram => fixed(
                "no es la interfaz instalada de ReWALL",
                "it is not the installed ReWALL interface",
            ),
            Self::Signature => fixed(
                "no está firmado como el servicio de ReWALL",
                "it is not signed like the ReWALL service",
            ),
            Self::Exited => fixed(
                "el programa que conectó ya ha terminado",
                "the program that connected has already exited",
            ),
            Self::Unknown(error) => error.text(lang),
        }
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

impl fmt::Display for NotUi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

impl std::error::Error for ServerError {}
impl std::error::Error for ConnectError {}
impl std::error::Error for NotUi {}

impl From<io::Error> for ServerError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<io::Error> for ConnectError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
