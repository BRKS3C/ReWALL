//! Rutas NT de WFP (`\device\harddiskvolume2\…`) a rutas normales (`C:\…`).
//!
//! WFP guarda el `appId` como ruta NT en minúsculas (`FwpmGetAppIdFromFileName0` hace la
//! conversión contraria). Para volver a la ruta normal se pregunta a `QueryDosDeviceW` a qué
//! dispositivo apunta cada letra de unidad (`GetLogicalDriveStringsW`). Portado del prototipo
//! `wfp-read` (`prototypes/wfp-read/src/paths.rs`, rama `proto/wfp-read`). Receta en
//! `SKILLS.md`, "Rutas NT a rutas normales".
//!
//! La ruta NT llega de fuera (condiciones de filtros ajenos, el `appId` de un evento) y **solo se
//! trata como texto**: no se abre ni se pasa a ninguna API. Lo único que se consulta son las
//! letras de unidad del sistema y sus dispositivos. Una ruta de red (`\device\mup\servidor\…`)
//! se traduce a `\\servidor\…` sin consultar nada, y `file_exists` la rechaza después.
//!
//! Límites:
//! - La ruta sale en minúsculas, como la da WFP. Sus mayúsculas reales
//!   (`GetFinalPathNameByHandleW`) llegan en el prompt 10.
//! - Desde el servicio (LocalSystem), `QueryDosDeviceW` solo ve las unidades globales: las
//!   unidades de red de un usuario no salen (y sus rutas NT son `\device\mup\…` de todas formas).

use std::path::PathBuf;

use rewall_model::ProbeError;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError, WIN32_ERROR};
use windows::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
use windows::core::PCWSTR;

use crate::{short, wide, win32_message};

/// Las rutas NT de dispositivo empiezan así.
const DEVICE_PREFIX: &str = r"\device\";

/// Las rutas de red (Multiple UNC Provider): `\device\mup\servidor\recurso\…`.
const MUP_PREFIX: &str = r"\device\mup\";

/// Una ruta NT no puede pasar de 32 767 caracteres (`UNICODE_STRING`).
const MAX_NT_PATH: usize = 32_767;

/// `GetLogicalDriveStringsW` da como mucho 26 unidades `X:\` con su cero, y un cero al final.
const DRIVES_BUFFER: usize = 26 * 4 + 1;

/// Primer intento para `QueryDosDeviceW` y, si no cabe, el máximo de una cadena de NT y su cero.
const DEVICE_BUFFER: usize = 1024;
const DEVICE_BUFFER_MAX: usize = MAX_NT_PATH + 1;

/// `prefix` sin distinguir mayúsculas ASCII y lo que queda detrás. `None` si no empieza así o
/// si el corte cae en medio de un carácter.
fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// Las letras de unidad del sistema y el dispositivo NT de cada una.
#[derive(Debug, Default)]
pub(crate) struct DeviceMap {
    /// `(\device\harddiskvolume2, C:)`, con el dispositivo en minúsculas ASCII.
    entries: Vec<(String, String)>,
    /// Letras cuyo dispositivo no se pudo leer, con el motivo.
    unreadable: Vec<String>,
}

impl DeviceMap {
    /// Lee las letras de unidad y sus dispositivos. Solo guarda los que son `\device\…`: un
    /// `subst` (`\??\C:\carpeta`) no es el volumen de nada que dé WFP.
    pub(crate) fn from_system() -> Result<Self, ProbeError> {
        let fail = |reason: String| ProbeError {
            what: "las letras de unidad".into(),
            reason,
        };
        let mut buf = [0u16; DRIVES_BUFFER];
        // SAFETY: el crate pasa al sistema el puntero y la longitud de `buf`, que es nuestro y
        // vive durante la llamada. Escribe como mucho esa longitud.
        let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) };
        let len = usize::try_from(len).unwrap_or(usize::MAX);
        if len == 0 {
            // SAFETY: sin parámetros; lee el error de la llamada anterior, del mismo hilo.
            let code = unsafe { GetLastError() };
            return Err(fail(win32_message(code)));
        }
        if len > buf.len() {
            // Si no cabe, devuelve la longitud que haría falta: con 26 letras no puede pasar.
            return Err(fail(format!(
                "GetLogicalDriveStringsW pide {len} caracteres"
            )));
        }
        let mut map = Self::default();
        let mut target = vec![0u16; DEVICE_BUFFER];
        for drive in buf[..len].split(|&c| c == 0).filter_map(drive_letter) {
            match query_device(&drive, &mut target) {
                Ok(Some(device)) if strip_prefix_ci(&device, DEVICE_PREFIX).is_some() => {
                    map.entries.push((device.to_ascii_lowercase(), drive));
                }
                Ok(_) => {}
                Err(code) => map
                    .unreadable
                    .push(format!("{drive} ({})", win32_message(code))),
            }
        }
        Ok(map)
    }

    /// La ruta normal de una ruta NT, solo como texto. `None` si no es de una letra de unidad
    /// (con `\` detrás de su dispositivo, para que `volume1` no case con `volume13`) ni de red.
    pub(crate) fn to_dos(&self, nt_path: &str) -> Option<String> {
        if let Some(rest) = strip_prefix_ci(nt_path, MUP_PREFIX) {
            return (!rest.is_empty()).then(|| format!(r"\\{rest}"));
        }
        self.entries.iter().find_map(|(device, drive)| {
            strip_prefix_ci(nt_path, device)
                .filter(|rest| rest.starts_with('\\'))
                .map(|rest| format!("{drive}{rest}"))
        })
    }
}

/// `C:` de un `C:\` de `GetLogicalDriveStringsW`; `None` si no es una letra y dos puntos.
fn drive_letter(item: &[u16]) -> Option<String> {
    let text = String::from_utf16(item).ok()?;
    let drive = text.strip_suffix('\\').unwrap_or(&text);
    let mut chars = drive.chars();
    match (chars.next(), chars.next(), chars.next()) {
        (Some(letter), Some(':'), None) if letter.is_ascii_alphabetic() => {
            Some(drive.to_ascii_uppercase())
        }
        _ => None,
    }
}

/// El dispositivo NT de una letra de unidad (`C:` → `\Device\HarddiskVolume2`), el primero si
/// hay varios. `target` se reutiliza entre letras y crece una vez si no cabe.
fn query_device(drive: &str, target: &mut Vec<u16>) -> Result<Option<String>, WIN32_ERROR> {
    let Some(name) = wide(drive) else {
        return Ok(None);
    };
    loop {
        // SAFETY: `name` termina en cero, no lleva otro y vive durante la llamada. El crate
        // pasa el puntero y la longitud de `target`, que es nuestro: escribe como mucho eso.
        let n = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(target.as_mut_slice())) };
        if n == 0 {
            // SAFETY: sin parámetros; lee el error de la llamada anterior, del mismo hilo.
            let code = unsafe { GetLastError() };
            if code == ERROR_INSUFFICIENT_BUFFER && target.len() < DEVICE_BUFFER_MAX {
                target.resize(DEVICE_BUFFER_MAX, 0);
                continue;
            }
            return Err(code);
        }
        let n = usize::try_from(n).unwrap_or(0).min(target.len());
        let first = target[..n].split(|&c| c == 0).next().unwrap_or(&[]);
        return Ok((!first.is_empty()).then(|| String::from_utf16_lossy(first)));
    }
}

/// La ruta normal de una ruta NT de WFP (ver la cabecera del módulo). `Ok(None)` si no es una
/// ruta de dispositivo (`System`, vacía) o si su volumen no tiene letra de unidad.
pub(crate) fn nt_to_dos_path(nt_path: &str) -> Result<Option<PathBuf>, ProbeError> {
    if strip_prefix_ci(nt_path, DEVICE_PREFIX).is_none() {
        return Ok(None);
    }
    let fail = |reason: String| ProbeError {
        what: format!("la ruta normal de {}", short(nt_path)),
        reason,
    };
    if nt_path.encode_utf16().count() > MAX_NT_PATH {
        return Err(fail("la ruta NT es demasiado larga".into()));
    }
    // Una ruta de red se traduce como texto: no hace falta consultar las unidades.
    let map = if strip_prefix_ci(nt_path, MUP_PREFIX).is_some() {
        DeviceMap::default()
    } else {
        DeviceMap::from_system()?
    };
    match map.to_dos(nt_path) {
        Some(dos) => Ok(Some(PathBuf::from(dos))),
        None if map.unreadable.is_empty() => Ok(None),
        // Quizá era de una de las letras que no se pudieron leer: no se sabe.
        None => Err(fail(format!(
            "no se pudo leer el dispositivo de {}",
            map.unreadable.join(", ")
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(entries: &[(&str, &str)]) -> DeviceMap {
        DeviceMap {
            entries: entries
                .iter()
                .map(|(device, drive)| ((*device).to_owned(), (*drive).to_owned()))
                .collect(),
            unreadable: Vec::new(),
        }
    }

    fn prototype_map() -> DeviceMap {
        map(&[
            (r"\device\harddiskvolume3", "C:"),
            (r"\device\harddiskvolume13", "D:"),
        ])
    }

    // --- Los del prototipo -------------------------------------------------------------------

    #[test]
    fn volumen_a_letra() {
        assert_eq!(
            prototype_map()
                .to_dos(r"\device\harddiskvolume3\program files\java\bin\java.exe")
                .as_deref(),
            Some(r"C:\program files\java\bin\java.exe")
        );
    }

    #[test]
    fn volume3_no_es_volume13() {
        let m = prototype_map();
        assert_eq!(
            m.to_dos(r"\device\harddiskvolume13\x.exe").as_deref(),
            Some(r"D:\x.exe")
        );
        assert_eq!(m.to_dos(r"\device\harddiskvolume31\x.exe"), None);
    }

    #[test]
    fn red_y_desconocidas() {
        assert_eq!(
            prototype_map()
                .to_dos(r"\device\mup\srv\share\a.exe")
                .as_deref(),
            Some(r"\\srv\share\a.exe")
        );
        assert_eq!(prototype_map().to_dos("System"), None);
    }

    // --- Nuevos -------------------------------------------------------------------------------

    #[test]
    fn volume1_no_es_volume13_en_ningun_orden() {
        let one_first = map(&[
            (r"\device\harddiskvolume1", "C:"),
            (r"\device\harddiskvolume13", "D:"),
        ]);
        let thirteen_first = map(&[
            (r"\device\harddiskvolume13", "D:"),
            (r"\device\harddiskvolume1", "C:"),
        ]);
        for m in [one_first, thirteen_first] {
            assert_eq!(
                m.to_dos(r"\device\harddiskvolume1\x.exe").as_deref(),
                Some(r"C:\x.exe")
            );
            assert_eq!(
                m.to_dos(r"\device\harddiskvolume13\x.exe").as_deref(),
                Some(r"D:\x.exe")
            );
            assert_eq!(m.to_dos(r"\device\harddiskvolume131\x.exe"), None);
        }
    }

    #[test]
    fn ruta_vacia_y_system_no_son_rutas() {
        for nt in ["", "System"] {
            assert_eq!(prototype_map().to_dos(nt), None, "{nt:?}");
            // No se consulta nada: no son rutas de dispositivo.
            assert_eq!(nt_to_dos_path(nt), Ok(None), "{nt:?}");
        }
    }

    #[test]
    fn sin_distinguir_mayusculas_y_conservando_el_resto() {
        assert_eq!(
            prototype_map()
                .to_dos(r"\Device\HarddiskVolume3\Windows\X.exe")
                .as_deref(),
            Some(r"C:\Windows\X.exe")
        );
    }

    #[test]
    fn el_dispositivo_solo_o_sin_separador_no_es_una_ruta() {
        let m = prototype_map();
        assert_eq!(m.to_dos(r"\device\harddiskvolume3"), None);
        assert_eq!(m.to_dos(r"\device\harddiskvolume3x\a.exe"), None);
        // El prototipo convertía `\device\mupx\a` en `\x\a`: hace falta `\` detrás de `mup`.
        assert_eq!(m.to_dos(r"\device\mupx\a.exe"), None);
        assert_eq!(m.to_dos(r"\device\mup"), None);
        assert_eq!(m.to_dos(r"\device\mup\"), None);
    }

    #[test]
    fn los_textos_raros_no_provocan_un_panico() {
        let m = prototype_map();
        for nt in [
            r"\device\harddiskvolumeñ\x.exe",
            "\\device\\harddisk\u{1F600}",
            r"\devi",
            "ñ",
            "\\device\\harddiskvolume3\\a\0b",
        ] {
            let _ = m.to_dos(nt);
            let _ = nt_to_dos_path(nt);
        }
    }

    #[test]
    fn una_ruta_de_red_se_traduce_sin_consultar_nada() {
        assert_eq!(
            nt_to_dos_path(r"\device\mup\192.0.2.1\recurso\a.exe"),
            Ok(Some(PathBuf::from(r"\\192.0.2.1\recurso\a.exe")))
        );
    }

    #[test]
    fn una_ruta_demasiado_larga_no_se_traduce() {
        let long = format!(r"\device\harddiskvolume3\{}", "x".repeat(MAX_NT_PATH));
        let err = nt_to_dos_path(&long).unwrap_err();
        assert!(err.reason.contains("demasiado larga"), "{err}");
        assert!(err.what.chars().count() < 120, "{err}");
    }

    #[test]
    fn solo_las_letras_de_unidad() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<_>>();
        assert_eq!(drive_letter(&w(r"C:\")).as_deref(), Some("C:"));
        assert_eq!(drive_letter(&w(r"d:\")).as_deref(), Some("D:"));
        for item in ["", r"\", r"CC:\", r"1:\", r"Ñ:\", r"C:\x"] {
            assert_eq!(drive_letter(&w(item)), None, "{item:?}");
        }
    }

    #[test]
    fn en_este_equipo_la_unidad_del_sistema_tiene_dispositivo() {
        // En cualquier Windows, la unidad de `SystemRoot` es un volumen `\device\…`.
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let drive = root[..2].to_ascii_uppercase();
        let m = DeviceMap::from_system().expect("se leen las unidades");
        let (device, _) = m
            .entries
            .iter()
            .find(|(_, d)| *d == drive)
            .unwrap_or_else(|| panic!("{drive} no sale: {m:?}"));
        assert!(device.starts_with(DEVICE_PREFIX), "{device}");
        assert_eq!(
            m.to_dos(&format!(r"{device}\windows")),
            Some(format!(r"{drive}\windows"))
        );
    }
}
