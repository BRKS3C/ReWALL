//! Lo que [`SystemProbe`](crate::SystemProbe) no pudo comprobar, **como datos**: qué se quería
//! saber ([`ProbeSubject`]) y por qué no se pudo ([`ProbeReason`]). Va dentro del diagnóstico, que
//! puede hacer el servicio, y se redacta al pintarlo, en el idioma de quien lo lee (R42).
//!
//! El texto que da Windows ([`WindowsError`]) se deja como venga: está en el idioma del sistema.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{KnownFolder, Lang, tr};

/// No se pudo responder a una pregunta (por ejemplo, acceso denegado). No es lo mismo que
/// "no existe": el diagnóstico debe decir que no lo sabe.
///
/// `Display` lo escribe en español, para los tests y el desarrollo; al usuario se le enseña
/// [`Self::text`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{}", self.text(Lang::Es))]
pub struct ProbeError {
    /// Qué se quería comprobar.
    pub what: ProbeSubject,
    /// Por qué no se pudo.
    pub reason: ProbeReason,
}

impl ProbeError {
    /// `no se pudo comprobar el servicio «x»: Acceso denegado.`
    pub fn text(&self, lang: Lang) -> String {
        let (what, reason) = (self.what.text(lang), self.reason.text(lang));
        tr!(
            lang,
            "no se pudo comprobar {what}: {reason}",
            "could not check {what}: {reason}"
        )
    }
}

/// Qué se quería comprobar. Los nombres y las rutas llegan de fuera: quien crea el error los
/// recorta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeSubject {
    /// Un servicio de Windows, por su nombre.
    Service {
        name: String,
    },
    /// Si existe un archivo o una carpeta.
    Exists {
        path: String,
    },
    /// La ruta NT de una ruta normal.
    NtPath {
        path: String,
    },
    /// La ruta normal de una ruta NT.
    DosPath {
        path: String,
    },
    /// La versión y la firma de un programa.
    Identity {
        path: String,
    },
    /// Lo que hay dentro de un archivo.
    Contents {
        path: String,
    },
    DriveLetters,
    InstalledPrograms,
    Folder {
        folder: KnownFolder,
    },
    /// Lo mismo, sin decir cuál: lo que ni se intentó comprobar.
    AnyExists,
    AnyDosPath,
    AnyService,
    AnyFolder,
    AnyIdentity,
}

impl ProbeSubject {
    /// Detrás de "no se pudo comprobar".
    pub fn text(&self, lang: Lang) -> String {
        match self {
            Self::Service { name } => tr!(lang, "el servicio «{name}»", "the service “{name}”"),
            Self::Exists { path } => tr!(lang, "si existe {path}", "whether {path} exists"),
            Self::NtPath { path } => tr!(lang, "la ruta NT de {path}", "the NT path of {path}"),
            Self::DosPath { path } => {
                tr!(
                    lang,
                    "la ruta normal de {path}",
                    "the regular path of {path}"
                )
            }
            Self::Identity { path } => {
                tr!(lang, "la identidad de {path}", "the identity of {path}")
            }
            Self::Contents { path } => {
                tr!(lang, "el contenido de {path}", "the contents of {path}")
            }
            Self::Folder { folder } => {
                let folder = folder.env_name();
                tr!(lang, "la carpeta {folder}", "the {folder} folder")
            }
            Self::DriveLetters => lang
                .pick("las letras de unidad", "the drive letters")
                .to_owned(),
            Self::InstalledPrograms => lang
                .pick("los programas instalados", "the installed programs")
                .to_owned(),
            Self::AnyExists => lang
                .pick("si existe un archivo", "whether a file exists")
                .to_owned(),
            Self::AnyDosPath => lang
                .pick(
                    "la ruta normal de una ruta NT",
                    "the regular path of an NT path",
                )
                .to_owned(),
            Self::AnyService => lang.pick("un servicio", "a service").to_owned(),
            Self::AnyFolder => lang
                .pick("una carpeta del sistema", "a system folder")
                .to_owned(),
            Self::AnyIdentity => lang
                .pick("la identidad de un programa", "the identity of a program")
                .to_owned(),
        }
    }
}

/// Un error de Windows: su número y el mensaje que da el sistema, que se deja como venga.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsError {
    pub code: WindowsCode,
    /// Vacío si Windows no tiene ninguno para ese número.
    pub message: String,
}

/// El número de un error de Windows, según quién lo da.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsCode {
    /// `ERROR_*`: se cita en decimal.
    Win32(u32),
    /// `HRESULT`: se cita en hexadecimal.
    Hresult(u32),
    /// No se cita: basta el mensaje.
    Unquoted,
}

/// Igual en los dos idiomas: `Acceso denegado. (error 5)`.
impl fmt::Display for WindowsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = &self.message;
        match (self.code, message.is_empty()) {
            (WindowsCode::Win32(code), true) => write!(f, "error {code}"),
            (WindowsCode::Win32(code), false) => write!(f, "{message} (error {code})"),
            (WindowsCode::Hresult(code), true) => write!(f, "error 0x{code:08X}"),
            (WindowsCode::Hresult(code), false) => write!(f, "{message} (0x{code:08X})"),
            (WindowsCode::Unquoted, _) => f.write_str(message),
        }
    }
}

/// Una letra de unidad cuyo dispositivo no se pudo leer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnreadableDrive {
    /// `C:`
    pub drive: String,
    pub error: WindowsError,
}

/// Una de las tres partes del registro donde se apuntan los programas instalados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryView {
    Machine64,
    Machine32,
    User,
}

impl RegistryView {
    fn text(self, lang: Lang) -> &'static str {
        match self {
            Self::Machine64 => lang.pick("HKLM, 64 bits", "HKLM, 64-bit"),
            Self::Machine32 => lang.pick("HKLM, 32 bits", "HKLM, 32-bit"),
            Self::User => "HKCU",
        }
    }
}

/// Por qué no se pudo comprobar algo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProbeReason {
    /// Un error de Windows (acceso denegado, unidad sin disco…).
    Windows(WindowsError),
    /// Hay más dueños de los que se comprueban, y este se quedó sin mirar.
    TooManyOwners,
    /// Comprobarlo llevaba demasiado tiempo (el servicio le pone un tope a lo que le piden).
    TimeLimit,

    // --- La ruta ---
    /// No es `X:\…`: es de red, relativa o de dispositivo.
    NotLocalPath,
    /// Es de una letra de unidad de red.
    NetworkDrive,
    NoSuchDrive,
    /// `GetDriveTypeW` dio un tipo que no se conoce.
    UnknownDriveType {
        drive_type: u32,
    },
    NulInPath,
    PathTooLong,
    NtPathTooLong,
    /// Un elemento es `.`, `..` o lleva `:`.
    BadPathElement,

    // --- Al abrirla ---
    NotFound,
    /// Pasa por un enlace, que no se sigue.
    Link,
    /// Pasa por algo de la nube o que no está entero en el disco.
    Offline,
    /// Pasa por otro tipo de punto de reanálisis, con esta etiqueta.
    ReparsePoint {
        tag: u32,
    },
    /// Otro programa tiene un *oplock* sobre el archivo.
    Oplock,
    /// Otro programa lo tiene abierto para escribir.
    InUse,
    /// El archivo se creó o cambió después de lo que se quería explicar.
    Changed,
    /// Pasa por una carpeta que distingue mayúsculas.
    CaseSensitive,
    /// Es una carpeta y se pedía un programa.
    FolderNotProgram,
    /// Es una carpeta y se pedía un archivo.
    FolderNotFile,
    /// Ocupa más de lo que se lee.
    TooLarge {
        size: u64,
        max: u64,
    },

    // --- Lo que contesta Windows ---
    /// Leyó más de lo que se le pidió.
    ReadOverflow,
    NoNtPath,
    DriveListTooLong {
        chars: usize,
    },
    UnreadableDrives {
        drives: Vec<UnreadableDrive>,
    },
    BadServiceName,
    ServiceConfigSizeMissing,
    ServiceConfigSizeUnexpected {
        bytes: u32,
    },
    Registry {
        view: RegistryView,
        error: WindowsError,
    },
}

impl ProbeReason {
    /// Un error del que Windows solo da el mensaje.
    pub fn windows_message(message: impl Into<String>) -> Self {
        Self::Windows(WindowsError {
            code: WindowsCode::Unquoted,
            message: message.into(),
        })
    }

    /// Detrás de dos puntos: sin mayúscula ni punto final (salvo los que ponga Windows).
    pub fn text(&self, lang: Lang) -> String {
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match self {
            Self::Windows(error) => error.to_string(),
            Self::TooManyOwners => fixed(
                "no se comprueba: hay demasiados proveedores y subcapas",
                "not checked: there are too many providers and sublayers",
            ),
            Self::TimeLimit => fixed(
                "no se comprueba: se estaba tardando demasiado",
                "not checked: it was taking too long",
            ),
            Self::NotLocalPath => fixed(
                "no es una ruta de una unidad local (C:\\…); ReWALL no consulta rutas de red",
                "it is not a path on a local drive (C:\\…); ReWALL does not look up network paths",
            ),
            Self::NetworkDrive => fixed(
                "es una unidad de red; ReWALL no consulta rutas de red",
                "it is a network drive; ReWALL does not look up network paths",
            ),
            Self::NoSuchDrive => fixed("esa unidad no existe", "that drive does not exist"),
            Self::UnknownDriveType { drive_type } => tr!(
                lang,
                "no se sabe qué tipo de unidad es ({drive_type})",
                "the drive type is not known ({drive_type})"
            ),
            Self::NulInPath => fixed(
                "la ruta lleva un carácter nulo",
                "the path contains a null character",
            ),
            Self::PathTooLong => fixed("la ruta es demasiado larga", "the path is too long"),
            Self::NtPathTooLong => {
                fixed("la ruta NT es demasiado larga", "the NT path is too long")
            }
            Self::BadPathElement => fixed(
                "la ruta lleva un elemento que no es un nombre de archivo (., .. o :)",
                "the path has an element that is not a file name (., .. or :)",
            ),
            Self::NotFound => fixed("no existe", "it does not exist"),
            Self::Link => fixed(
                "la ruta pasa por un enlace (simbólico o junction) y ReWALL no sigue enlaces: \
                 podría llevar a la red",
                "the path goes through a link (symbolic link or junction) and ReWALL does not \
                 follow links: it could lead to the network",
            ),
            Self::Offline => fixed(
                "la ruta pasa por un archivo o una carpeta de la nube, o que no está entero en el \
                 disco, y ReWALL no lo descarga",
                "the path goes through a cloud file or folder, or one that is not fully on the \
                 disk, and ReWALL does not download it",
            ),
            Self::ReparsePoint { tag } => tr!(
                lang,
                "la ruta pasa por un punto de reanálisis (etiqueta 0x{tag:08X}) y ReWALL no lo sigue",
                "the path goes through a reparse point (tag 0x{tag:08X}) and ReWALL does not \
                 follow it"
            ),
            Self::Oplock => fixed(
                "otro programa tiene reservado el archivo (oplock) y ReWALL no espera a que lo \
                 suelte",
                "another program has the file reserved (oplock) and ReWALL does not wait for it to \
                 be released",
            ),
            Self::InUse => fixed(
                "otro programa tiene el archivo abierto para escribir en él (o sin dejar leerlo), \
                 y ReWALL no lee un archivo que puede cambiar mientras lo lee",
                "another program has the file open for writing (or does not let others read it), \
                 and ReWALL does not read a file that can change while it is being read",
            ),
            Self::Changed => fixed(
                "el archivo se creó o cambió después del bloqueo, y puede no ser el del programa que se \
                 bloqueó",
                "the file was created or changed after the block, and may not be that of the program that \
                 was blocked",
            ),
            Self::CaseSensitive => fixed(
                "la ruta pasa por una carpeta que distingue mayúsculas y minúsculas, y en ella la \
                 ruta (WFP la da en minúsculas) puede ser la de otro archivo",
                "the path goes through a case-sensitive folder, where the path (WFP gives it in \
                 lower case) may be that of another file",
            ),
            Self::FolderNotProgram => fixed(
                "es una carpeta, no un programa",
                "it is a folder, not a program",
            ),
            Self::FolderNotFile => fixed(
                "es una carpeta, no un archivo",
                "it is a folder, not a file",
            ),
            Self::TooLarge { size, max } => tr!(
                lang,
                "ocupa {size} bytes, más de los {max} que se leen",
                "it takes up {size} bytes, more than the {max} that are read"
            ),
            Self::ReadOverflow => fixed(
                "Windows dijo haber leído más de lo que cabe",
                "Windows claimed to have read more than fits",
            ),
            Self::NoNtPath => fixed(
                "Windows no dio la ruta NT del archivo abierto",
                "Windows did not give the NT path of the open file",
            ),
            Self::DriveListTooLong { chars } => tr!(
                lang,
                "GetLogicalDriveStringsW pide {chars} caracteres",
                "GetLogicalDriveStringsW asks for {chars} characters"
            ),
            Self::UnreadableDrives { drives } => {
                let drives: Vec<String> = drives
                    .iter()
                    .map(|d| format!("{} ({})", d.drive, d.error))
                    .collect();
                let drives = drives.join(", ");
                tr!(
                    lang,
                    "no se pudo leer el dispositivo de {drives}",
                    "could not read the device of {drives}"
                )
            }
            Self::BadServiceName => fixed(
                "no es un nombre de servicio válido",
                "it is not a valid service name",
            ),
            Self::ServiceConfigSizeMissing => fixed(
                "QueryServiceConfigW no dijo qué tamaño necesita",
                "QueryServiceConfigW did not say what size it needs",
            ),
            Self::ServiceConfigSizeUnexpected { bytes } => tr!(
                lang,
                "QueryServiceConfigW pide un tamaño inesperado ({bytes} bytes)",
                "QueryServiceConfigW asks for an unexpected size ({bytes} bytes)"
            ),
            Self::Registry { view, error } => format!("{}: {error}", view.text(lang)),
        }
    }
}

impl fmt::Display for ProbeReason {
    /// En español, como el de [`ProbeError`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

/// Por qué no vale una firma o por qué no se pudo comprobar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SignatureReason {
    /// Lo que dice Windows (`WinVerifyTrust`, leer el archivo…).
    Windows(WindowsError),
    /// La raíz de su cadena de certificados solo la admite el usuario, no el equipo.
    UserRoot,
    /// Windows la dio por buena, pero no dejó su cadena de certificados.
    NoChain,
    /// No se pudo abrir el almacén de raíces del equipo.
    RootStore { error: WindowsError },
    /// Un archivo de más de estos MiB no se comprueba.
    TooLarge { max_mib: u64 },
    /// No es un ejecutable (PE).
    NotExecutable,
}

impl SignatureReason {
    pub fn text(&self, lang: Lang) -> String {
        let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
        match self {
            Self::Windows(error) => error.to_string(),
            Self::UserRoot => fixed(
                "la raíz de su cadena de certificados no está en el almacén del equipo \
                 (LocalMachine\\Root): solo la admite el usuario",
                "the root of its certificate chain is not in the machine store \
                 (LocalMachine\\Root): only the user trusts it",
            ),
            Self::NoChain => fixed(
                "no se pudo leer la cadena de certificados de la firma",
                "the certificate chain of the signature could not be read",
            ),
            Self::RootStore { error } => tr!(
                lang,
                "no se pudo abrir el almacén de raíces del equipo: {error}",
                "the machine's root store could not be opened: {error}"
            ),
            Self::TooLarge { max_mib } => tr!(
                lang,
                "el archivo mide más de {max_mib} MiB y no se comprueba su firma",
                "the file is larger than {max_mib} MiB and its signature is not checked"
            ),
            Self::NotExecutable => fixed(
                "no es un ejecutable (PE): no se comprueba su firma",
                "it is not an executable (PE): its signature is not checked",
            ),
        }
    }
}

impl fmt::Display for SignatureReason {
    /// En español, como el de [`ProbeError`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text(Lang::Es))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied() -> WindowsError {
        WindowsError {
            code: WindowsCode::Win32(5),
            message: "Acceso denegado.".into(),
        }
    }

    #[test]
    fn el_mismo_error_se_lee_en_los_dos_idiomas() {
        let error = ProbeError {
            what: ProbeSubject::Service {
                name: "mpssvc".into(),
            },
            reason: ProbeReason::Windows(denied()),
        };
        assert_eq!(
            error.text(Lang::Es),
            "no se pudo comprobar el servicio «mpssvc»: Acceso denegado. (error 5)"
        );
        // El mensaje de Windows se deja como venga.
        assert_eq!(
            error.text(Lang::En),
            "could not check the service “mpssvc”: Acceso denegado. (error 5)"
        );
        assert_eq!(error.to_string(), error.text(Lang::Es));
    }

    #[test]
    fn viaja_como_datos_y_vuelve() {
        let error = ProbeError {
            what: ProbeSubject::InstalledPrograms,
            reason: ProbeReason::Registry {
                view: RegistryView::Machine32,
                error: denied(),
            },
        };
        let json = serde_json::to_string(&error).unwrap();
        assert!(!json.contains("no se pudo"), "{json}");
        assert_eq!(serde_json::from_str::<ProbeError>(&json).unwrap(), error);
        let windows = ProbeReason::Windows(denied());
        let json = serde_json::to_string(&windows).unwrap();
        assert_eq!(serde_json::from_str::<ProbeReason>(&json).unwrap(), windows);
    }

    /// Un texto en inglés no lleva nada en español: ni sus letras ni sus signos.
    #[track_caller]
    fn assert_translated(es: &str, en: &str) {
        assert_ne!(es, en);
        assert!(
            en.chars().all(|c| c.is_ascii() || "“”…".contains(c)),
            "{en}"
        );
        for text in [es, en] {
            assert!(!text.ends_with('.') && !text.contains("  "), "{text:?}");
        }
    }

    #[test]
    fn cada_cosa_que_se_comprueba_se_nombra_en_los_dos_idiomas() {
        let path = || r"C:\x.exe".to_owned();
        for subject in [
            ProbeSubject::Service { name: "x".into() },
            ProbeSubject::Exists { path: path() },
            ProbeSubject::NtPath { path: path() },
            ProbeSubject::DosPath { path: path() },
            ProbeSubject::Identity { path: path() },
            ProbeSubject::Contents { path: path() },
            ProbeSubject::DriveLetters,
            ProbeSubject::InstalledPrograms,
            ProbeSubject::Folder {
                folder: KnownFolder::ProgramFiles,
            },
            ProbeSubject::AnyExists,
            ProbeSubject::AnyDosPath,
            ProbeSubject::AnyService,
            ProbeSubject::AnyFolder,
            ProbeSubject::AnyIdentity,
        ] {
            assert_translated(&subject.text(Lang::Es), &subject.text(Lang::En));
        }
    }

    #[test]
    fn cada_motivo_se_redacta_en_los_dos_idiomas() {
        let quiet = || WindowsError {
            code: WindowsCode::Win32(5),
            message: String::new(),
        };
        for reason in [
            ProbeReason::TooManyOwners,
            ProbeReason::TimeLimit,
            ProbeReason::NotLocalPath,
            ProbeReason::NetworkDrive,
            ProbeReason::NoSuchDrive,
            ProbeReason::UnknownDriveType { drive_type: 9 },
            ProbeReason::NulInPath,
            ProbeReason::PathTooLong,
            ProbeReason::NtPathTooLong,
            ProbeReason::BadPathElement,
            ProbeReason::NotFound,
            ProbeReason::Link,
            ProbeReason::Offline,
            ProbeReason::ReparsePoint { tag: 0x8000_001B },
            ProbeReason::Oplock,
            ProbeReason::InUse,
            ProbeReason::Changed,
            ProbeReason::CaseSensitive,
            ProbeReason::FolderNotProgram,
            ProbeReason::FolderNotFile,
            ProbeReason::TooLarge { size: 9, max: 5 },
            ProbeReason::ReadOverflow,
            ProbeReason::NoNtPath,
            ProbeReason::DriveListTooLong { chars: 900 },
            ProbeReason::UnreadableDrives {
                drives: vec![UnreadableDrive {
                    drive: "D:".into(),
                    error: quiet(),
                }],
            },
            ProbeReason::BadServiceName,
            ProbeReason::ServiceConfigSizeMissing,
            ProbeReason::ServiceConfigSizeUnexpected { bytes: 9 },
            ProbeReason::Registry {
                view: RegistryView::Machine64,
                error: quiet(),
            },
        ] {
            assert_translated(&reason.text(Lang::Es), &reason.text(Lang::En));
        }
        for reason in [
            SignatureReason::UserRoot,
            SignatureReason::NoChain,
            SignatureReason::RootStore { error: quiet() },
            SignatureReason::TooLarge { max_mib: 512 },
            SignatureReason::NotExecutable,
        ] {
            assert_translated(&reason.text(Lang::Es), &reason.text(Lang::En));
        }
    }

    #[test]
    fn el_numero_de_un_error_de_windows_se_cita_segun_su_tipo() {
        let text = |code, message: &str| {
            WindowsError {
                code,
                message: message.into(),
            }
            .to_string()
        };
        assert_eq!(text(WindowsCode::Win32(5), ""), "error 5");
        assert_eq!(text(WindowsCode::Win32(5), "No."), "No. (error 5)");
        assert_eq!(
            text(WindowsCode::Hresult(0x800B_0100), ""),
            "error 0x800B0100"
        );
        assert_eq!(
            text(WindowsCode::Hresult(0x800B_0100), "No."),
            "No. (0x800B0100)"
        );
        assert_eq!(text(WindowsCode::Unquoted, "No."), "No.");
    }
}
