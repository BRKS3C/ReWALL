//! Recurso de versión de un ejecutable (`VS_VERSIONINFO`): descripción, producto, editor y
//! versión, leídos **del handle** que ya está abierto sin seguir enlaces (`files.rs`), con un
//! lector propio: [`crate::pe`] busca el recurso en el archivo y [`parse_version`] lo lee.
//! Nada vuelve a abrir la ruta (antes, `GetFileVersionInfoW` y `LoadLibraryExW` sí lo hacían).
//!
//! `VS_VERSIONINFO` es un árbol de nodos: cada uno empieza con su longitud total (`wLength`), la
//! de su valor (`wValueLength`) y su tipo (`wType`: 1 texto, 0 binario), sigue su clave en UTF-16
//! terminada en cero, relleno hasta múltiplo de 4, su valor, relleno y sus hijos. La raíz se llama
//! `VS_VERSION_INFO` y su valor es la parte fija (`VS_FIXEDFILEINFO`, con la firma `0xFEEF04BD`):
//! de ahí sale la versión, tal como está en el archivo (`GetFileVersionInfoW` mentía con los
//! archivos de Windows a los procesos sin manifiesto de Windows 10). Sus hijos:
//! `StringFileInfo`, con una tabla de textos por idioma y página de códigos (`040904B0`), y
//! `VarFileInfo`, cuyo `Translation` dice qué tablas hay. Se prueban en ese orden y, si no dan
//! nada, las de inglés de EE. UU. que usan casi todos los programas y, al final, la primera.
//!
//! **Traducciones**: los programas de Windows guardan sus textos traducidos en
//! `<idioma>\<archivo>.mui`, junto al programa. Se abre relativo al handle de la carpeta del
//! programa, también sin seguir enlaces, con el idioma de la interfaz de Windows
//! ([`open_translation`]). Sus textos solo van primero si el `.mui` es de verdad del programa
//! (`identity.rs`): los dos con firma válida del mismo firmante y la misma suma en su
//! configuración MUI ([`same_mui_checksum`]). La suma sola no basta, porque cualquiera puede
//! leerla del programa y copiarla en un `.mui` falso; la firma sí, porque cubre la suma del
//! `.mui`. Si no, salen los textos del propio programa, que su firma también cubre.
//!
//! Los textos los pone quien compiló el programa: se limpian con [`clean_text`] (sin caracteres
//! de control ni de dirección del texto, y de longitud limitada) antes de mostrarlos.

use rewall_model::VersionInfo;
use windows::Win32::Globalization::{GetUserDefaultUILanguage, LCIDToLocaleName};
use windows::Win32::Storage::FileSystem::FILE_GENERIC_READ;

use crate::clean_text;
use crate::files::{OpenedPath, Want, open_in};
use crate::pe;

/// Cuántas traducciones de `\VarFileInfo\Translation` se prueban como mucho.
const MAX_TRANSLATIONS: usize = 8;

/// Tablas de inglés de EE. UU. que se prueban si las declaradas no dan nada: Unicode (`04B0`),
/// Windows-1252 (`04E4`) y sin página de códigos.
const FALLBACK_TRANSLATIONS: [(u16, u16); 3] = [(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0409, 0)];

/// Firma de `VS_FIXEDFILEINFO` (`dwSignature`) y su tamaño.
const FIXED_SIGNATURE: u32 = 0xFEEF_04BD;
const FIXED_SIZE: usize = 52;

/// Hijos que se miran, como mucho, en cada nodo.
const MAX_CHILDREN: usize = 256;

/// Caracteres de una clave, como mucho (las de verdad tienen menos de 30).
const MAX_KEY: usize = 64;

/// Lo más largo que puede ser un nombre de idioma (`LOCALE_NAME_MAX_LENGTH`).
const LOCALE_NAME_MAX_LENGTH: usize = 85;

/// Firma de la configuración MUI y dónde está su suma (16 bytes), que es la misma en el programa
/// y en sus `.mui`.
const MUI_SIGNATURE: u32 = 0xFECD_FECD;
const MUI_CHECKSUM: std::ops::Range<usize> = 44..60;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let b = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// `at` redondeado hacia arriba a múltiplo de 4.
fn align4(at: usize) -> usize {
    at.saturating_add(3) & !3
}

/// Un nodo de `VS_VERSIONINFO`, con posiciones dentro del recurso entero.
struct Node {
    /// Dónde acaba: su `wLength`, recortado a lo que hay.
    end: usize,
    key: String,
    value_start: usize,
    value_end: usize,
    children_start: usize,
}

/// El nodo que empieza en `start`, sin pasar de `limit` (el final de su padre).
fn node_at(buf: &[u8], start: usize, limit: usize) -> Option<Node> {
    let length = usize::from(u16_at(buf, start)?);
    if length < 6 {
        return None;
    }
    let end = start.checked_add(length)?.min(limit).min(buf.len());
    let value_length = usize::from(u16_at(buf, start + 2)?);
    let text = u16_at(buf, start + 4)? == 1;
    let mut at = start + 6;
    let mut key = Vec::new();
    loop {
        if at + 2 > end || key.len() > MAX_KEY {
            return None;
        }
        let unit = u16_at(buf, at)?;
        at += 2;
        if unit == 0 {
            break;
        }
        key.push(unit);
    }
    let value_start = align4(at).min(end);
    // Los textos cuentan caracteres; lo binario, bytes.
    let value_bytes = if text {
        value_length.saturating_mul(2)
    } else {
        value_length
    };
    let value_end = value_start.saturating_add(value_bytes).min(end);
    Some(Node {
        end,
        key: String::from_utf16_lossy(&key),
        value_start,
        value_end,
        children_start: align4(value_end).min(end),
    })
}

/// Los hijos de un nodo (como mucho [`MAX_CHILDREN`]).
fn children(buf: &[u8], parent: &Node) -> Vec<Node> {
    let mut list = Vec::new();
    let mut at = parent.children_start;
    while at + 6 <= parent.end && list.len() < MAX_CHILDREN {
        let Some(child) = node_at(buf, at, parent.end) else {
            break;
        };
        let next = align4(child.end);
        list.push(child);
        if next <= at {
            break;
        }
        at = next;
    }
    list
}

/// El texto de un valor: UTF-16 hasta el primer cero.
fn utf16_text(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|&unit| unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Lo que se lee de un `VS_VERSIONINFO`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedVersion {
    /// `a.b.c.d` de la parte fija.
    fixed: Option<String>,
    /// Las tablas que declara `\VarFileInfo\Translation`.
    translations: Vec<(u16, u16)>,
    /// Las tablas de textos: su clave (`040904B0`, en mayúsculas) y sus parejas (nombre, texto).
    tables: Vec<(String, Vec<(String, String)>)>,
}

impl ParsedVersion {
    /// El texto `field`, limpio, de la primera tabla que lo tenga: las declaradas, las de
    /// reserva y, al final, cualquiera.
    fn field(&self, field: &str) -> Option<String> {
        let mut order: Vec<(u16, u16)> = self.translations.clone();
        for fallback in FALLBACK_TRANSLATIONS {
            if !order.contains(&fallback) {
                order.push(fallback);
            }
        }
        let in_table = |strings: &[(String, String)]| {
            strings
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(field))
                .and_then(|(_, text)| clean_text(text))
        };
        order
            .iter()
            .find_map(|(lang, codepage)| {
                let key = format!("{lang:04X}{codepage:04X}");
                self.tables
                    .iter()
                    .find(|(table, _)| *table == key)
                    .and_then(|(_, strings)| in_table(strings))
            })
            .or_else(|| {
                self.tables
                    .iter()
                    .find_map(|(_, strings)| in_table(strings))
            })
    }
}

/// Lee un `VS_VERSIONINFO`. `None` si no lo es (la raíz no se llama `VS_VERSION_INFO`).
pub(crate) fn parse_version(buf: &[u8]) -> Option<ParsedVersion> {
    let root = node_at(buf, 0, buf.len())?;
    if root.key != "VS_VERSION_INFO" {
        return None;
    }
    let mut parsed = ParsedVersion {
        fixed: parse_fixed(buf.get(root.value_start..root.value_end)?),
        ..ParsedVersion::default()
    };
    for child in children(buf, &root) {
        match child.key.as_str() {
            "StringFileInfo" => {
                for table in children(buf, &child) {
                    let strings = children(buf, &table)
                        .into_iter()
                        .map(|s| {
                            // El valor llega hasta el final del nodo: hay programas que cuentan
                            // su longitud en bytes y no en caracteres.
                            let text = buf.get(s.value_start..s.end).unwrap_or(&[]);
                            (s.key, utf16_text(text))
                        })
                        .collect();
                    parsed
                        .tables
                        .push((table.key.to_ascii_uppercase(), strings));
                }
            }
            "VarFileInfo" => {
                for var in children(buf, &child) {
                    if var.key == "Translation" {
                        let value = buf.get(var.value_start..var.value_end).unwrap_or(&[]);
                        parsed.translations = parse_translations(value);
                    }
                }
            }
            _ => {}
        }
    }
    Some(parsed)
}

/// `a.b.c.d` de un `VS_FIXEDFILEINFO`, si lleva su firma.
fn parse_fixed(value: &[u8]) -> Option<String> {
    if value.len() < FIXED_SIZE || u32_at(value, 0)? != FIXED_SIGNATURE {
        return None;
    }
    Some(format_version(u32_at(value, 8)?, u32_at(value, 12)?))
}

/// Las parejas (idioma, página de códigos) de `\VarFileInfo\Translation`, sin repetir.
fn parse_translations(bytes: &[u8]) -> Vec<(u16, u16)> {
    let mut list = Vec::new();
    for item in bytes.as_chunks::<4>().0.iter().take(MAX_TRANSLATIONS) {
        let pair = (
            u16::from_le_bytes([item[0], item[1]]),
            u16::from_le_bytes([item[2], item[3]]),
        );
        if !list.contains(&pair) {
            list.push(pair);
        }
    }
    list
}

/// `21.0.5.0` de las dos palabras de versión de `VS_FIXEDFILEINFO`.
fn format_version(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
}

/// El nombre del idioma de la interfaz de Windows (`es-ES`), para buscar el `.mui`. Solo letras
/// ASCII, cifras y guiones: va a ser el nombre de una carpeta.
fn ui_language() -> Option<Vec<u16>> {
    // SAFETY: sin parámetros.
    let language = unsafe { GetUserDefaultUILanguage() };
    let mut buf = [0u16; LOCALE_NAME_MAX_LENGTH];
    // SAFETY: el crate pasa el puntero y la longitud de `buf`, que es nuestro, y Windows escribe
    // como mucho eso. El LCID de un idioma con el orden por defecto es su LANGID.
    let n = unsafe { LCIDToLocaleName(u32::from(language), Some(&mut buf), 0) };
    // `n` cuenta el cero final.
    let name = buf.get(..usize::try_from(n).ok()?.checked_sub(1)?)?;
    let valid = |c: &u16| u8::try_from(*c).is_ok_and(|b| b.is_ascii_alphanumeric() || b == b'-');
    (!name.is_empty() && name.iter().all(valid)).then(|| name.to_vec())
}

/// El `.mui` del programa abierto, `<idioma>\<archivo>.mui` en su carpeta, sin seguir enlaces, y
/// el nombre del idioma. `file_name` es el nombre del programa. `None` si no está.
pub(crate) fn open_translation(
    opened: &OpenedPath,
    file_name: &[u16],
) -> Option<(OpenedPath, Vec<u16>)> {
    let folder = opened.folder()?;
    let language = ui_language()?;
    let mut mui = file_name.to_vec();
    mui.extend(".mui".encode_utf16());
    let file = open_in(folder, &[&language, &mui], FILE_GENERIC_READ, Want::File).ok()?;
    Some((file, language))
}

/// La suma de una configuración MUI, si lleva su firma.
fn mui_checksum(config: &[u8]) -> Option<[u8; 16]> {
    if u32_at(config, 0)? != MUI_SIGNATURE {
        return None;
    }
    config.get(MUI_CHECKSUM)?.try_into().ok()
}

/// ¿Tienen el programa y el `.mui` la misma suma en su configuración MUI?
pub(crate) fn same_mui_checksum(program: &OpenedPath, mui: &OpenedPath) -> bool {
    let program = pe::mui_config(program.file()).and_then(|c| mui_checksum(&c));
    let mui = pe::mui_config(mui.file()).and_then(|c| mui_checksum(&c));
    matches!((program, mui), (Some(a), Some(b)) if a == b)
}

/// El recurso de versión del archivo abierto. `None` si no tiene o no se puede leer (no es un
/// ejecutable, está mal formado…). `translation` es su `.mui`, ya comprobado (`identity.rs`):
/// si lo hay, sus textos van primero.
pub(crate) fn version_info(
    opened: &OpenedPath,
    translation: Option<&OpenedPath>,
) -> Option<VersionInfo> {
    let own = parse_version(&pe::version_resource(opened.file())?)?;
    let translated = translation.and_then(|mui| parse_version(&pe::version_resource(mui.file())?));
    let field = |name: &str| {
        translated
            .as_ref()
            .and_then(|t| t.field(name))
            .or_else(|| own.field(name))
    };
    let info = VersionInfo {
        description: field("FileDescription"),
        product: field("ProductName"),
        company: field("CompanyName"),
        version: own.fixed.clone().or_else(|| own.field("FileVersion")),
    };
    (info != VersionInfo::default()).then_some(info)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// El idioma de la interfaz, como texto, para los tests de otros módulos.
    pub(crate) fn ui_language_name() -> Option<String> {
        ui_language().and_then(|name| String::from_utf16(&name).ok())
    }

    #[test]
    fn las_traducciones_se_leen_en_orden_y_sin_repetir() {
        let bytes = [
            0x0A, 0x0C, 0xB0, 0x04, // 0C0A (español) / 04B0
            0x09, 0x04, 0xB0, 0x04, // 0409 / 04B0
            0x0A, 0x0C, 0xB0, 0x04, // repetida
            0x01, // suelto: se ignora
        ];
        assert_eq!(
            parse_translations(&bytes),
            vec![(0x0C0A, 0x04B0), (0x0409, 0x04B0)]
        );
        assert!(parse_translations(&[]).is_empty());
    }

    #[test]
    fn no_se_prueban_mas_de_ocho_traducciones() {
        let bytes: Vec<u8> = (0u16..100)
            .flat_map(|i| [i.to_le_bytes(), 0x04B0u16.to_le_bytes()].concat())
            .collect();
        assert_eq!(parse_translations(&bytes).len(), MAX_TRANSLATIONS);
    }

    /// Un nodo de `VS_VERSIONINFO`: cabecera, clave, relleno, valor, relleno e hijos.
    fn node(key: &str, value: &[u8], text: bool, children: &[Vec<u8>]) -> Vec<u8> {
        let mut n = vec![0u8; 6];
        n.extend(key.encode_utf16().chain(Some(0)).flat_map(u16::to_le_bytes));
        n.resize(align4(n.len()), 0);
        n.extend(value);
        for child in children {
            n.resize(align4(n.len()), 0);
            n.extend(child);
        }
        let length = u16::try_from(n.len()).unwrap();
        let value_length = if text { value.len() / 2 } else { value.len() };
        n[0..2].copy_from_slice(&length.to_le_bytes());
        n[2..4].copy_from_slice(&u16::try_from(value_length).unwrap().to_le_bytes());
        n[4..6].copy_from_slice(&u16::from(text).to_le_bytes());
        n
    }

    fn text(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(Some(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn fixed(ms: u32, ls: u32) -> Vec<u8> {
        let mut f = Vec::new();
        for word in [FIXED_SIGNATURE, 0x0001_0000, ms, ls] {
            f.extend(word.to_le_bytes());
        }
        f.resize(FIXED_SIZE, 0);
        f
    }

    /// Un `VS_VERSIONINFO` completo con una tabla `table` de textos y su `Translation`.
    fn resource(table: &str, translation: &[u8], strings: &[(&str, &str)]) -> Vec<u8> {
        let strings: Vec<Vec<u8>> = strings
            .iter()
            .map(|(k, v)| node(k, &text(v), true, &[]))
            .collect();
        let table = node(table, &[], true, &strings);
        let string_info = node("StringFileInfo", &[], true, &[table]);
        let var = node("Translation", translation, false, &[]);
        let var_info = node("VarFileInfo", &[], true, &[var]);
        node(
            "VS_VERSION_INFO",
            &fixed(0x0015_0000, 0x0005_0000),
            false,
            &[string_info, var_info],
        )
    }

    #[test]
    fn se_leen_la_version_y_los_textos() {
        let r = resource(
            "040904b0",
            &[0x09, 0x04, 0xB0, 0x04],
            &[
                ("FileDescription", "Java(TM) Platform SE binary"),
                ("CompanyName", "Oracle Corporation"),
                ("ProductName", "Java(TM) Platform SE 21.0.5"),
            ],
        );
        let parsed = parse_version(&r).expect("es un VS_VERSIONINFO");
        assert_eq!(parsed.fixed.as_deref(), Some("21.0.5.0"));
        assert_eq!(parsed.translations, vec![(0x0409, 0x04B0)]);
        assert_eq!(
            parsed.field("FileDescription").as_deref(),
            Some("Java(TM) Platform SE binary")
        );
        // Los nombres de los textos no distinguen mayúsculas, como en VerQueryValueW.
        assert_eq!(
            parsed.field("companyname").as_deref(),
            Some("Oracle Corporation")
        );
        assert_eq!(parsed.field("FileVersion"), None);
    }

    #[test]
    fn una_tabla_no_declarada_se_usa_al_final() {
        let r = resource("0C0A04B0", &[], &[("FileDescription", "Programa")]);
        let parsed = parse_version(&r).unwrap();
        assert!(parsed.translations.is_empty());
        assert_eq!(parsed.field("FileDescription").as_deref(), Some("Programa"));
    }

    #[test]
    fn la_parte_fija_se_lee_del_recurso() {
        let r = node(
            "VS_VERSION_INFO",
            &fixed(0x000A_0000, 0x65F4_265A),
            false,
            &[],
        );
        assert_eq!(
            parse_version(&r).and_then(|p| p.fixed).as_deref(),
            Some("10.0.26100.9818")
        );
    }

    #[test]
    fn un_recurso_mal_formado_no_da_version() {
        let good = node("VS_VERSION_INFO", &fixed(0x000A_0000, 0), false, &[]);
        let fixed_of = |r: &[u8]| parse_version(r).and_then(|p| p.fixed);
        assert!(fixed_of(&good).is_some());
        assert_eq!(fixed_of(&[]), None);
        assert_eq!(fixed_of(&good[..50]), None);
        let mut bad_key = good.clone();
        bad_key[6] = b'X';
        assert_eq!(parse_version(&bad_key), None);
        let mut bad_signature = good.clone();
        bad_signature[40] ^= 0xFF;
        assert_eq!(fixed_of(&bad_signature), None);
        let mut no_value = good;
        no_value[2] = 0;
        no_value[3] = 0;
        assert_eq!(fixed_of(&no_value), None);
    }

    #[test]
    fn ningun_recurso_cortado_o_cambiado_provoca_un_panico() {
        let good = resource(
            "040904B0",
            &[0x09, 0x04, 0xB0, 0x04],
            &[("FileDescription", "Programa"), ("CompanyName", "Editor")],
        );
        for len in 0..good.len() {
            let _ = parse_version(&good[..len]);
        }
        for i in 0..good.len() {
            for byte in [0x00, 0x01, 0xFF] {
                let mut bad = good.clone();
                bad[i] = byte;
                if let Some(parsed) = parse_version(&bad) {
                    let _ = parsed.field("FileDescription");
                }
            }
        }
    }

    #[test]
    fn la_version_fija_son_cuatro_numeros() {
        assert_eq!(format_version(0x0015_0000, 0x0005_0000), "21.0.5.0");
        assert_eq!(format_version(0x000A_0000, 0x6590_0001), "10.0.26000.1");
    }

    #[test]
    fn el_idioma_de_la_interfaz_es_un_nombre_de_carpeta() {
        if let Some(name) = ui_language() {
            let name = String::from_utf16(&name).unwrap();
            assert!(name.contains('-') || name.len() == 2, "{name}");
            assert!(!name.contains(['\\', '/', '.']), "{name}");
        }
    }

    #[test]
    fn la_suma_mui_necesita_su_firma() {
        let mut config = vec![0u8; 60];
        config[..4].copy_from_slice(&MUI_SIGNATURE.to_le_bytes());
        config[44..60].copy_from_slice(&[7u8; 16]);
        assert_eq!(mui_checksum(&config), Some([7u8; 16]));
        assert_eq!(mui_checksum(&config[..59]), None);
        config[0] ^= 1;
        assert_eq!(mui_checksum(&config), None);
    }

    #[test]
    fn el_recurso_de_un_pe_minimo_se_lee_entero() {
        let r = resource(
            "040904B0",
            &[0x09, 0x04, 0xB0, 0x04],
            &[("FileDescription", "X")],
        );
        let pe = crate::pe::tests::tiny_pe(&r);
        let parsed = parse_version(&crate::pe::version_resource(pe.as_slice()).unwrap()).unwrap();
        assert_eq!(parsed.field("FileDescription").as_deref(), Some("X"));
        assert_eq!(parsed.fixed.as_deref(), Some("21.0.5.0"));
    }
}
