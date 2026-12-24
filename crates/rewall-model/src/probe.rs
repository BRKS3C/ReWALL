//! `SystemProbe`: lo que el diagnóstico pregunta al sistema.
//!
//! El motor de diagnóstico (`rewall-diag`) no habla con Windows: pregunta a través de este
//! *trait*. `rewall-sys` da la implementación real (`LiveProbe`) y los tests usan una falsa.
//! Desde el prompt 10 también da la identidad del programa ([`ProgramIdentity`]: versión y
//! firma).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{ProbeError, SignatureReason, UtcTime};

/// Con qué archivo está una ruta en este momento. Cambia si en ella hay otro, o si al que había lo han tocado
/// (escrito, renombrado o cambiados sus atributos). Solo sirve para comparar: no se guarda ni se envía.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileStamp {
    /// El volumen y el identificador del archivo en él.
    pub volume: u64,
    pub id: u128,
    pub size: u64,
    pub created: UtcTime,
    /// La última vez que cambió algo de él, también su nombre.
    pub changed: UtcTime,
}

impl FileStamp {
    /// Si se creó o cambió después de `time`: lo que hay ahora puede no ser lo que había entonces.
    pub fn changed_after(&self, time: UtcTime) -> bool {
        self.created > time || self.changed > time
    }
}

/// Tipo de arranque de un servicio (`SERVICE_*_START`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StartType {
    Boot,
    System,
    Automatic,
    Manual,
    Disabled,
    Other(u32),
}

impl StartType {
    pub fn from_raw(value: u32) -> Self {
        match value {
            0 => Self::Boot,
            1 => Self::System,
            2 => Self::Automatic,
            3 => Self::Manual,
            4 => Self::Disabled,
            other => Self::Other(other),
        }
    }
}

/// Estado de un servicio de Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ServiceState {
    /// No hay ningún servicio con ese nombre.
    Missing,
    /// El servicio existe.
    Present {
        start_type: StartType,
        running: bool,
    },
}

/// Carpetas del sistema en las que se instalan los programas. La tabla de proveedores conocidos
/// de `rewall-diag` dice dónde busca cada producto su programa a partir de ellas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KnownFolder {
    /// `Program Files`: programas de 64 bits.
    ProgramFiles,
    /// `Program Files (x86)`: programas de 32 bits en un Windows de 64 bits.
    ProgramFilesX86,
}

impl KnownFolder {
    /// Nombre de la variable de entorno equivalente, para mostrar una ruta sin resolver
    /// (`%ProgramFiles%\…`).
    pub fn env_name(self) -> &'static str {
        match self {
            Self::ProgramFiles => "ProgramFiles",
            Self::ProgramFilesX86 => "ProgramFiles(x86)",
        }
    }
}

/// Una entrada de "Programas y características" (`...\CurrentVersion\Uninstall\*`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallEntry {
    /// Nombre de la subclave del registro.
    pub key_name: String,
    pub display_name: String,
    #[serde(default)]
    pub publisher: Option<String>,
    #[serde(default)]
    pub display_version: Option<String>,
    #[serde(default)]
    pub install_location: Option<String>,
    #[serde(default)]
    pub uninstall_string: Option<String>,
}

/// Identidad de un ejecutable (R03): lo que dice su recurso de versión y su firma digital.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramIdentity {
    /// Su recurso de versión. `None` si no tiene o no se pudo leer.
    #[serde(default)]
    pub version: Option<VersionInfo>,
    /// Su firma digital.
    pub signature: Signature,
}

/// Textos del recurso de versión de un ejecutable (`VS_VERSIONINFO`), en el idioma de su
/// primera traducción. Los pone quien compiló el programa: son datos de fuera, sin verificar.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    /// `FileDescription`: lo que el programa dice ser (`Java(TM) Platform SE binary`).
    #[serde(default)]
    pub description: Option<String>,
    /// `ProductName`: el producto al que pertenece.
    #[serde(default)]
    pub product: Option<String>,
    /// `CompanyName`: el editor.
    #[serde(default)]
    pub company: Option<String>,
    /// Versión del archivo (`21.0.5.0`).
    #[serde(default)]
    pub version: Option<String>,
}

/// Firma digital (Authenticode) de un ejecutable, comprobada **sin conexiones de red**: sin
/// mirar la revocación en línea ni descargar certificados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Signature {
    /// Firmado y la firma es válida.
    Valid {
        /// A nombre de quién está el certificado que firma.
        #[serde(default)]
        signer: Option<String>,
        source: SignatureSource,
    },
    /// Firmado, pero la firma no es válida (archivo modificado, certificado en el que Windows
    /// no confía, caducado…).
    Invalid {
        #[serde(default)]
        signer: Option<String>,
        source: SignatureSource,
        /// Por qué no es válida.
        reason: SignatureReason,
    },
    /// Sin firma. `catalog_checked` dice si también se buscó en los catálogos de Windows (muchos
    /// ejecutables de Windows solo están firmados ahí); si es `false`, solo se sabe que no
    /// tiene firma incrustada.
    Unsigned { catalog_checked: bool },
    /// No se pudo comprobar.
    Unknown { reason: SignatureReason },
}

/// Dónde está la firma.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureSource {
    /// Dentro del propio ejecutable.
    Embedded,
    /// En un catálogo de Windows (`%SystemRoot%\System32\CatRoot`), que firma el resumen
    /// (*hash*) del archivo.
    Catalog,
}

/// Lo que el diagnóstico pregunta al sistema.
///
/// **Nunca toca la red.** Las rutas llegan de fuera (condiciones de filtros que puede crear
/// cualquier programa con permiso en WFP y el `appId` de un evento, que es la ruta del proceso)
/// y pueden ser de red (`\device\mup\…`, `\\servidor\…`). Abrir o consultar una de ellas haría
/// que el equipo se conectara a ese servidor y se autenticara con su cuenta (desde el servicio,
/// la del equipo), y ReWALL no se conecta a nada. Con una ruta que no es de una unidad local,
/// una implementación no la consulta y responde que no lo sabe (`ProbeError`).
pub trait SystemProbe {
    /// ¿Existe este archivo o esta carpeta? Acepta rutas normales de unidades locales
    /// (`C:\…`); con cualquier otra, `ProbeError` sin consultarla.
    fn file_exists(&self, path: &Path) -> Result<bool, ProbeError>;

    /// Ruta normal de una ruta NT de WFP (`\device\harddiskvolume2\…` → `C:\…`), con sus
    /// mayúsculas reales si el archivo existe (WFP la da en minúsculas). `None` si su volumen
    /// no tiene letra de unidad o no es una ruta (`System`). Una ruta de red
    /// (`\device\mup\servidor\recurso` → `\\servidor\recurso`) se traduce solo como texto, sin
    /// abrirla. Receta en `SKILLS.md`, "Rutas NT a rutas normales".
    fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError>;

    /// Estado del servicio con ese nombre corto (`mpssvc`, `BFE`…).
    fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError>;

    /// Programas instalados, de la máquina y del usuario, en 64 y 32 bits.
    fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError>;

    /// Ruta de una carpeta del sistema (`C:\Program Files`). `None` si no existe en este
    /// equipo (`Program Files (x86)` en un Windows de 32 bits).
    fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError>;

    /// Identidad del ejecutable de esta ruta normal: su recurso de versión y su firma digital
    /// (R03). `Ok(None)` si el archivo no existe. Como [`Self::file_exists`], solo acepta rutas
    /// de unidades locales (`C:\…`); con cualquier otra, `ProbeError` sin consultarla. La firma
    /// se comprueba sin conexiones de red.
    fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError>;

    /// Con qué archivo está esta ruta normal ([`FileStamp`]), sin leerlo. `Ok(None)` si no existe. Como
    /// [`Self::program_identity`], solo acepta rutas de unidades locales.
    fn file_stamp(&self, path: &Path) -> Result<Option<FileStamp>, ProbeError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ProbeReason, ProbeSubject};

    /// Una sonda falsa, para comprobar que el *trait* se puede implementar y usar como objeto.
    struct Fake;

    impl SystemProbe for Fake {
        fn file_stamp(
            &self,
            _: &std::path::Path,
        ) -> Result<Option<crate::FileStamp>, crate::ProbeError> {
            Ok(None)
        }
        fn file_exists(&self, path: &Path) -> Result<bool, ProbeError> {
            Ok(path.ends_with("amwall.exe"))
        }

        fn nt_to_dos_path(&self, nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
            Ok(nt_path
                .strip_prefix(r"\device\harddiskvolume2\")
                .map(|rest| PathBuf::from(format!(r"C:\{rest}"))))
        }

        fn service_state(&self, name: &str) -> Result<ServiceState, ProbeError> {
            match name {
                "mpssvc" => Ok(ServiceState::Present {
                    start_type: StartType::Automatic,
                    running: true,
                }),
                "secreto" => Err(ProbeError {
                    what: ProbeSubject::Service { name: name.into() },
                    reason: ProbeReason::windows_message("acceso denegado"),
                }),
                _ => Ok(ServiceState::Missing),
            }
        }

        fn uninstall_entries(&self) -> Result<Vec<UninstallEntry>, ProbeError> {
            Ok(Vec::new())
        }

        fn known_folder(&self, folder: KnownFolder) -> Result<Option<PathBuf>, ProbeError> {
            Ok(match folder {
                KnownFolder::ProgramFiles => Some(PathBuf::from(r"C:\Program Files")),
                KnownFolder::ProgramFilesX86 => None,
            })
        }

        fn program_identity(&self, path: &Path) -> Result<Option<ProgramIdentity>, ProbeError> {
            Ok(path.ends_with("amwall.exe").then(|| ProgramIdentity {
                version: Some(VersionInfo {
                    description: Some("amwall".into()),
                    ..VersionInfo::default()
                }),
                signature: Signature::Unsigned {
                    catalog_checked: true,
                },
            }))
        }
    }

    #[test]
    fn trait_object() {
        let probe: &dyn SystemProbe = &Fake;
        assert_eq!(
            probe.file_exists(Path::new(r"C:\amwall\amwall.exe")),
            Ok(true)
        );
        assert_eq!(probe.service_state("amwall"), Ok(ServiceState::Missing));
        assert!(matches!(
            probe.service_state("mpssvc"),
            Ok(ServiceState::Present { running: true, .. })
        ));
        let err = probe.service_state("secreto").unwrap_err();
        assert_eq!(
            err.to_string(),
            "no se pudo comprobar el servicio «secreto»: acceso denegado"
        );
        assert!(probe.uninstall_entries().unwrap().is_empty());
        assert_eq!(
            probe.nt_to_dos_path(r"\device\harddiskvolume2\x\y.exe"),
            Ok(Some(PathBuf::from(r"C:\x\y.exe")))
        );
        assert_eq!(probe.nt_to_dos_path("System"), Ok(None));
        assert_eq!(
            probe.known_folder(KnownFolder::ProgramFiles),
            Ok(Some(PathBuf::from(r"C:\Program Files")))
        );
        assert_eq!(probe.known_folder(KnownFolder::ProgramFilesX86), Ok(None));
        assert_eq!(KnownFolder::ProgramFilesX86.env_name(), "ProgramFiles(x86)");
        let identity = probe
            .program_identity(Path::new(r"C:\amwall\amwall.exe"))
            .unwrap()
            .expect("existe");
        assert_eq!(
            identity.signature,
            Signature::Unsigned {
                catalog_checked: true
            }
        );
        assert_eq!(probe.program_identity(Path::new(r"C:\x.exe")), Ok(None));
    }

    #[test]
    fn la_firma_se_serializa_con_su_estado() {
        let valid = Signature::Valid {
            signer: Some("Microsoft Windows".into()),
            source: SignatureSource::Catalog,
        };
        let json = serde_json::to_string(&valid).unwrap();
        assert_eq!(
            json,
            r#"{"state":"valid","signer":"Microsoft Windows","source":"catalog"}"#
        );
        assert_eq!(serde_json::from_str::<Signature>(&json).unwrap(), valid);
        let unsigned: Signature =
            serde_json::from_str(r#"{"state":"unsigned","catalog_checked":false}"#).unwrap();
        assert_eq!(
            unsigned,
            Signature::Unsigned {
                catalog_checked: false
            }
        );
    }

    #[test]
    fn start_types() {
        assert_eq!(StartType::from_raw(2), StartType::Automatic);
        assert_eq!(StartType::from_raw(4), StartType::Disabled);
        assert_eq!(StartType::from_raw(9), StartType::Other(9));
    }
}
