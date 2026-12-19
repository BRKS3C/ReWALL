//! Recurso de versión de un ejecutable (`VS_VERSIONINFO`): descripción, producto, editor y
//! versión, con `GetFileVersionInfoW` y `VerQueryValueW`.
//!
//! Los textos están en una tabla por idioma (`\StringFileInfo\<idioma><página de códigos>\…`).
//! Qué tablas hay lo dice `\VarFileInfo\Translation`; se prueban en ese orden y, si no dan nada,
//! las de inglés de EE. UU. que usan casi todos los programas. `GetFileVersionInfoW` los da en
//! el idioma de Windows si el programa trae sus traducciones (`.mui`).
//!
//! La versión sale de la parte fija (`VS_FIXEDFILEINFO`), que siempre son cuatro números, pero
//! **leída del recurso tal como está en el archivo** (`LoadLibraryExW` como datos y
//! `FindResourceW`): `GetFileVersionInfoW` miente con los archivos de Windows a los procesos
//! sin manifiesto de Windows 10 (da `6.2.26100.9818` por `10.0.26100.9818`), y la respuesta
//! de ReWALL no puede depender de cómo se compiló el proceso que la usa. Si no se puede, sale del
//! texto `FileVersion`.
//!
//! Los textos los pone quien compiló el programa: se limpian con [`clean_text`] (sin caracteres
//! de control ni de dirección del texto, y de longitud limitada) antes de mostrarlos.

use rewall_model::VersionInfo;
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::System::LibraryLoader::{
    FindResourceW, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE, LoadLibraryExW,
    LoadResource, LockResource, SizeofResource,
};
use windows::core::PCWSTR;

use crate::clean_text;
use crate::files::LocalPath;

/// Tamaño máximo del recurso de versión que se lee. El `VS_VERSIONINFO` mide como mucho
/// 64 KiB (su longitud es de 16 bits); Windows pide algo más para su conversión interna.
const MAX_VERSION_SIZE: u32 = 1 << 20;

/// Cuántas traducciones de `\VarFileInfo\Translation` se prueban como mucho.
const MAX_TRANSLATIONS: usize = 8;

/// Tablas de inglés de EE. UU. que se prueban si las declaradas no dan nada: Unicode (`04B0`),
/// Windows-1252 (`04E4`) y sin página de códigos.
const FALLBACK_TRANSLATIONS: [(u16, u16); 3] = [(0x0409, 0x04B0), (0x0409, 0x04E4), (0x0409, 0)];

/// Firma de `VS_FIXEDFILEINFO` (`dwSignature`).
const FIXED_SIGNATURE: u32 = 0xFEEF_04BD;

/// El recurso de versión leído, en un búfer alineado a 4 bytes como espera `VerQueryValueW`.
struct VersionBlock {
    words: Vec<u32>,
    /// Bytes útiles del búfer (lo que pidió `GetFileVersionInfoSizeW`).
    len: usize,
}

impl VersionBlock {
    fn read(local: &LocalPath) -> Option<Self> {
        // SAFETY: la ruta termina en cero y vive durante la llamada; el segundo parámetro es
        // opcional y no se usa.
        let size = unsafe { GetFileVersionInfoSizeW(local.as_pcwstr(), None) };
        if size == 0 || size > MAX_VERSION_SIZE {
            return None;
        }
        let len = usize::try_from(size).ok()?;
        let mut words = vec![0u32; len.div_ceil(4)];
        // SAFETY: `words` es nuestro, mide al menos `size` bytes y vive durante la llamada;
        // Windows escribe como mucho `size` bytes.
        unsafe { GetFileVersionInfoW(local.as_pcwstr(), None, size, words.as_mut_ptr().cast()) }
            .ok()?;
        Some(Self { words, len })
    }

    fn bytes(&self) -> &[u8] {
        // SAFETY: ver un `[u32]` como bytes siempre es válido; `len` no pasa del tamaño del
        // búfer (`words` mide `len.div_ceil(4)` palabras).
        unsafe { std::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
    }

    /// Lo que da `VerQueryValueW` para `sub_block`, como bytes copiados del propio búfer.
    /// `unit` es el tamaño de lo que cuenta su longitud: 2 para textos (cuenta caracteres) y 1
    /// para lo demás (cuenta bytes). `None` si no está o si empieza fuera del búfer.
    fn query(&self, sub_block: &str, unit: usize) -> Option<&[u8]> {
        let name = crate::wide(sub_block)?;
        let mut value: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut count = 0u32;
        // SAFETY: el bloque es el que llenó GetFileVersionInfoW y vive durante la llamada; el
        // nombre termina en cero. Windows deja en `value` un puntero dentro del bloque.
        let found = unsafe {
            VerQueryValueW(
                self.words.as_ptr().cast(),
                windows::core::PCWSTR(name.as_ptr()),
                &mut value,
                &mut count,
            )
        };
        if !found.as_bool() || value.is_null() {
            return None;
        }
        // No se lee el puntero: se calcula dónde cae dentro del búfer y se toma de ahí.
        let bytes = self.bytes();
        let start = (value as usize).checked_sub(bytes.as_ptr() as usize)?;
        let len = usize::try_from(count).ok()?.saturating_mul(unit);
        // Si la longitud se pasa del final (algún archivo la da mal), se corta ahí.
        let end = start.saturating_add(len).min(bytes.len());
        bytes.get(start..end)
    }

    /// Un texto de la tabla `lang`/`codepage`, limpio. `None` si no está o queda vacío.
    fn string(&self, (lang, codepage): (u16, u16), field: &str) -> Option<String> {
        let path = format!(r"\StringFileInfo\{lang:04X}{codepage:04X}\{field}");
        let bytes = self.query(&path, 2)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|&unit| unit != 0)
            .collect();
        clean_text(&String::from_utf16_lossy(&units))
    }

    /// Las tablas de textos que declara el archivo, en su orden, y después las de reserva.
    fn translations(&self) -> Vec<(u16, u16)> {
        let mut list: Vec<(u16, u16)> = self
            .query(r"\VarFileInfo\Translation", 1)
            .map(parse_translations)
            .unwrap_or_default();
        for fallback in FALLBACK_TRANSLATIONS {
            if !list.contains(&fallback) {
                list.push(fallback);
            }
        }
        list
    }
}

/// Un ejecutable cargado solo como datos (sin ejecutar nada de él), para leer sus recursos. Se
/// descarga al soltarlo.
struct DataModule(HMODULE);

impl Drop for DataModule {
    fn drop(&mut self) {
        // SAFETY: el módulo lo cargó LoadLibraryExW y solo se descarga aquí, una vez.
        let _ = unsafe { FreeLibrary(self.0) };
    }
}

/// `MAKEINTRESOURCE(id)`: un recurso por número en vez de por nombre.
fn int_resource(id: u16) -> PCWSTR {
    PCWSTR(std::ptr::without_provenance(usize::from(id)))
}

/// Número del recurso de versión (`VS_VERSION_INFO`) y su tipo (`RT_VERSION`).
const VS_VERSION_INFO: u16 = 1;
const RT_VERSION: u16 = 16;

/// Los bytes del recurso de versión tal como están en el archivo.
fn raw_version_resource(local: &LocalPath) -> Option<Vec<u8>> {
    // SAFETY: la ruta termina en cero y vive durante la llamada. Como datos e imagen de
    // recursos, Windows proyecta el archivo sin ejecutar nada de él (lo mismo que hace por
    // dentro GetFileVersionInfoW). El módulo pasa enseguida a `DataModule`.
    let module = unsafe {
        LoadLibraryExW(
            local.as_pcwstr(),
            None,
            LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
        )
    }
    .ok()?;
    let module = DataModule(module);
    // SAFETY: el módulo está cargado mientras viva `module`; el nombre y el tipo son números.
    let info = unsafe {
        FindResourceW(
            Some(module.0),
            int_resource(VS_VERSION_INFO),
            int_resource(RT_VERSION),
        )
    };
    if info.is_invalid() {
        return None;
    }
    // SAFETY: `info` es un recurso de este módulo, que sigue cargado.
    let size = unsafe { SizeofResource(Some(module.0), info) };
    if size == 0 || size > MAX_VERSION_SIZE {
        return None;
    }
    // SAFETY: igual que arriba.
    let data = unsafe { LoadResource(Some(module.0), info) }.ok()?;
    // SAFETY: `data` es el recurso cargado; el puntero vale mientras siga cargado el módulo.
    let pointer = unsafe { LockResource(data) };
    if pointer.is_null() {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    // SAFETY: el recurso mide `size` bytes dentro de la imagen proyectada, que vive hasta que se
    // suelte `module` (después de copiarlos).
    Some(unsafe { std::slice::from_raw_parts(pointer.cast::<u8>(), size) }.to_vec())
}

/// `a.b.c.d` de la parte fija de un recurso de versión: `VS_VERSIONINFO` empieza con su
/// longitud, la de su valor y su tipo (tres `u16`), la clave `VS_VERSION_INFO` terminada en cero
/// y relleno hasta múltiplo de 4; ahí está `VS_FIXEDFILEINFO` (52 bytes), con su firma.
fn parse_fixed_version(resource: &[u8]) -> Option<String> {
    const KEY_OFFSET: usize = 6;
    const FIXED_OFFSET: usize = 40;
    const FIXED_SIZE: usize = 52;
    let u16_at = |i: usize| -> Option<u16> {
        let b = resource.get(i..i + 2)?;
        Some(u16::from_le_bytes([b[0], b[1]]))
    };
    let u32_at = |i: usize| -> Option<u32> {
        let b = resource.get(i..i + 4)?;
        Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    if usize::from(u16_at(2)?) < FIXED_SIZE {
        return None;
    }
    let key: Vec<u8> = "VS_VERSION_INFO\0"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    if resource.get(KEY_OFFSET..KEY_OFFSET + key.len())? != key.as_slice() {
        return None;
    }
    if u32_at(FIXED_OFFSET)? != FIXED_SIGNATURE {
        return None;
    }
    Some(format_version(
        u32_at(FIXED_OFFSET + 8)?,
        u32_at(FIXED_OFFSET + 12)?,
    ))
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

/// El recurso de versión de un archivo. `None` si no tiene o no se puede leer (no es un
/// ejecutable, acceso denegado…).
pub(crate) fn version_info(local: &LocalPath) -> Option<VersionInfo> {
    let block = VersionBlock::read(local)?;
    let translations = block.translations();
    let field = |name: &str| {
        translations
            .iter()
            .find_map(|&translation| block.string(translation, name))
    };
    let info = VersionInfo {
        description: field("FileDescription"),
        product: field("ProductName"),
        company: field("CompanyName"),
        version: raw_version_resource(local)
            .as_deref()
            .and_then(parse_fixed_version)
            .or_else(|| field("FileVersion")),
    };
    (info != VersionInfo::default()).then_some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Un `VS_VERSIONINFO` mínimo con su parte fija.
    fn resource(ms: u32, ls: u32) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend(92u16.to_le_bytes()); // wLength
        r.extend(52u16.to_le_bytes()); // wValueLength
        r.extend(0u16.to_le_bytes()); // wType
        r.extend(
            "VS_VERSION_INFO\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        r.extend([0, 0]); // relleno hasta 40
        for word in [FIXED_SIGNATURE, 0x0001_0000, ms, ls] {
            r.extend(word.to_le_bytes());
        }
        r.resize(92, 0);
        r
    }

    #[test]
    fn la_parte_fija_se_lee_del_recurso() {
        assert_eq!(
            parse_fixed_version(&resource(0x000A_0000, 0x65F4_265A)).as_deref(),
            Some("10.0.26100.9818")
        );
    }

    #[test]
    fn un_recurso_mal_formado_no_da_version() {
        let good = resource(0x000A_0000, 0);
        assert_eq!(parse_fixed_version(&[]), None);
        assert_eq!(parse_fixed_version(&good[..50]), None);
        let mut bad_key = good.clone();
        bad_key[6] = b'X';
        assert_eq!(parse_fixed_version(&bad_key), None);
        let mut bad_signature = good.clone();
        bad_signature[40] ^= 0xFF;
        assert_eq!(parse_fixed_version(&bad_signature), None);
        let mut no_value = good;
        no_value[2] = 0;
        no_value[3] = 0;
        assert_eq!(parse_fixed_version(&no_value), None);
    }

    #[test]
    fn la_version_fija_son_cuatro_numeros() {
        assert_eq!(format_version(0x0015_0000, 0x0005_0000), "21.0.5.0");
        assert_eq!(format_version(0x000A_0000, 0x6590_0001), "10.0.26000.1");
    }
}
