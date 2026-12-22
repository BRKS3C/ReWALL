//! El recurso de versión (`RT_VERSION`) de un ejecutable, leído del archivo con un lector
//! propio: cabeceras PE, tabla de secciones y directorio de recursos, sin cargar el archivo ni
//! ejecutar nada de él, y sin volver a abrir su ruta (se lee del handle que ya está abierto sin
//! seguir enlaces, `files.rs`).
//!
//! Antes se usaban `GetFileVersionInfoW` y `LoadLibraryExW`, que abren el archivo por su ruta.
//! El formato (`winnt.h`): la cabecera DOS (`MZ`) dice dónde está la de NT (`e_lfanew`, en el
//! byte `0x3C`); tras la firma `PE\0\0` vienen la cabecera de archivo (20 bytes), la opcional
//! (PE32 o PE32+, con sus directorios de datos; el de recursos es el tercero) y la tabla de
//! secciones (40 bytes cada una). El directorio de recursos es un árbol de tres niveles: tipo
//! (`RT_VERSION` = 16, o el tipo con nombre `MUI`), nombre (1) e idioma, y cada hoja da la
//! dirección virtual (RVA) y el tamaño de los datos. Un nombre de texto es su longitud (16 bits)
//! y sus caracteres UTF-16.
//!
//! El archivo lo pone quien sea: todo se lee con límites (tamaños, número de secciones y de
//! entradas) y comprobando que cada lectura cae dentro de lo que dice su sección. Lo que no
//! cuadra da `None` ("sin recurso de versión"), nunca un pánico.

use windows::Win32::Storage::FileSystem::ReadFile;
use windows::Win32::System::IO::{OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0};

use crate::files::OwnedHandle;

/// Lo más lejos que se busca la cabecera NT (`e_lfanew`).
const MAX_NT_OFFSET: u32 = 1 << 20;

/// Windows no carga imágenes de más de 96 secciones.
const MAX_SECTIONS: usize = 96;

/// Entradas que se miran, como mucho, en cada directorio de recursos.
const MAX_ENTRIES: usize = 4096;

/// Entradas con nombre de texto cuyo nombre se lee, como mucho, en cada directorio.
const MAX_NAMED: usize = 64;

/// Caracteres de un nombre de recurso, como mucho.
const MAX_NAME: u16 = 64;

/// Tamaño máximo del recurso de versión. Un `VS_VERSIONINFO` mide como mucho 64 KiB (su
/// longitud es de 16 bits).
pub(crate) const MAX_RESOURCE: u32 = 1 << 20;

/// Lo más que se lee de una vez: el recurso, la cabecera opcional (64 KiB como mucho) o las
/// entradas de un directorio (32 KiB).
const MAX_READ: usize = 1 << 20;

/// Tipo del recurso de versión (`RT_VERSION`) y su número (`VS_VERSION_INFO`).
const RT_VERSION: u32 = 16;
const VS_VERSION_INFO: u32 = 1;

/// Tipo del recurso de configuración MUI (con nombre, no con número) y su número.
const RT_MUI: &str = "MUI";
const MUI_CONFIG: u32 = 1;

/// Cómo se busca una entrada de un directorio de recursos.
#[derive(Debug, Clone, Copy)]
enum ResourceId {
    /// Por número (`MAKEINTRESOURCE`).
    Number(u32),
    /// Por nombre de texto, sin distinguir mayúsculas ASCII.
    Name(&'static str),
}

/// En una entrada de un directorio de recursos, el bit alto del nombre dice que es un nombre de
/// texto (no un número), y el del dato, que apunta a otro directorio (no a una hoja).
const HIGH_BIT: u32 = 0x8000_0000;

/// Algo de donde leer bytes por su posición.
pub(crate) trait ReadAt {
    /// Los `len` bytes desde `offset`; `None` si no se pueden leer todos.
    fn read_at(&self, offset: u64, len: usize) -> Option<Vec<u8>>;
}

impl ReadAt for [u8] {
    fn read_at(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        let start = usize::try_from(offset).ok()?;
        self.get(start..start.checked_add(len)?).map(<[u8]>::to_vec)
    }
}

impl ReadAt for OwnedHandle {
    /// Con `ReadFile` y la posición en un `OVERLAPPED`: el handle es síncrono
    /// (`FILE_SYNCHRONOUS_IO_NONALERT`), así que la lectura termina antes de volver.
    fn read_at(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        if len > MAX_READ {
            return None;
        }
        let mut buf = vec![0u8; len];
        let mut done = 0usize;
        while done < len {
            let position = offset.checked_add(u64::try_from(done).ok()?)?;
            let mut overlapped = OVERLAPPED {
                Anonymous: OVERLAPPED_0 {
                    Anonymous: OVERLAPPED_0_0 {
                        // Las dos mitades de la posición: se corta a propósito.
                        Offset: position as u32,
                        OffsetHigh: (position >> 32) as u32,
                    },
                },
                ..OVERLAPPED::default()
            };
            let mut read = 0u32;
            // SAFETY: el handle es válido mientras viva `self`; el crate pasa el puntero y la
            // longitud de lo que queda de `buf`, que es nuestro, y Windows escribe como mucho
            // eso. Con un handle síncrono, `overlapped` solo da la posición y no se usa después.
            unsafe {
                ReadFile(
                    self.raw(),
                    Some(&mut buf[done..]),
                    Some(&mut read),
                    Some(&mut overlapped),
                )
            }
            .ok()?;
            if read == 0 {
                return None;
            }
            done = done.checked_add(usize::try_from(read).ok()?)?;
        }
        Some(buf)
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let b = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Una sección de la imagen: dónde está en memoria (RVA) y en el archivo.
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_pointer: u32,
}

/// Lo que hace falta para pasar de una RVA a una posición del archivo.
struct Image {
    sections: Vec<Section>,
    size_of_headers: u32,
}

impl Image {
    /// La posición en el archivo de `len` bytes desde la RVA `rva`. `None` si no caen enteros
    /// dentro de los datos de una sección (o de las cabeceras).
    fn offset(&self, rva: u32, len: u32) -> Option<u64> {
        for s in &self.sections {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva - s.virtual_address < span {
                let delta = rva - s.virtual_address;
                if delta.checked_add(len)? > s.raw_size {
                    return None;
                }
                return Some(u64::from(s.raw_pointer) + u64::from(delta));
            }
        }
        (rva.checked_add(len)? <= self.size_of_headers).then_some(u64::from(rva))
    }
}

/// El directorio de recursos de una imagen.
struct Resources<'a, R: ReadAt + ?Sized> {
    file: &'a R,
    image: &'a Image,
    rva: u32,
    size: u32,
}

impl<R: ReadAt + ?Sized> Resources<'_, R> {
    /// `len` bytes desde `offset` del directorio de recursos.
    fn read(&self, offset: u32, len: u32) -> Option<Vec<u8>> {
        if offset.checked_add(len)? > self.size {
            return None;
        }
        let position = self.image.offset(self.rva.checked_add(offset)?, len)?;
        self.file.read_at(position, usize::try_from(len).ok()?)
    }

    /// Las entradas (nombre o número, dato) del directorio que empieza en `offset`.
    fn entries(&self, offset: u32) -> Option<Vec<(u32, u32)>> {
        let header = self.read(offset, 16)?;
        let named = usize::from(u16_at(&header, 12)?);
        let ids = usize::from(u16_at(&header, 14)?);
        let count = named.saturating_add(ids).min(MAX_ENTRIES);
        let bytes = self.read(offset.checked_add(16)?, u32::try_from(count * 8).ok()?)?;
        let word = |b: &[u8; 4]| u32::from_le_bytes(*b);
        Some(
            bytes
                .as_chunks::<4>()
                .0
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[name, data]| (word(name), word(data)))
                .collect(),
        )
    }

    /// El dato de la entrada `id` del directorio que empieza en `offset`.
    fn find(&self, offset: u32, id: ResourceId) -> Option<u32> {
        let entries = self.entries(offset)?;
        match id {
            ResourceId::Number(number) => entries
                .into_iter()
                .find(|&(name, _)| name & HIGH_BIT == 0 && name == number)
                .map(|(_, data)| data),
            ResourceId::Name(wanted) => entries
                .into_iter()
                .filter(|&(name, _)| name & HIGH_BIT != 0)
                .take(MAX_NAMED)
                .find(|&(name, _)| {
                    self.name(name & !HIGH_BIT)
                        .is_some_and(|text| text.eq_ignore_ascii_case(wanted))
                })
                .map(|(_, data)| data),
        }
    }

    /// El nombre de texto que empieza en `offset`: su longitud y sus caracteres UTF-16.
    fn name(&self, offset: u32) -> Option<String> {
        let length = u16_at(&self.read(offset, 2)?, 0)?;
        if length > MAX_NAME {
            return None;
        }
        let bytes = self.read(offset.checked_add(2)?, u32::from(length) * 2)?;
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16(&units).ok()
    }

    /// El dato de la primera entrada (el primer idioma).
    fn first(&self, offset: u32) -> Option<u32> {
        self.entries(offset)?.first().map(|&(_, data)| data)
    }
}

/// El desplazamiento de un subdirectorio, si el dato apunta a uno.
fn subdirectory(data: u32) -> Option<u32> {
    (data & HIGH_BIT != 0).then_some(data & !HIGH_BIT)
}

/// El desplazamiento de una hoja, si el dato apunta a una.
fn leaf(data: u32) -> Option<u32> {
    (data & HIGH_BIT == 0).then_some(data)
}

/// `true` si el archivo empieza como una imagen PE: la cabecera DOS (`MZ`), la firma `PE\0\0`
/// donde dice `e_lfanew` y una cabecera opcional PE32 o PE32+. Es lo que hace que Windows elija
/// el SIP de PE para verificar su firma, el que la lee del handle (`signature.rs`).
pub(crate) fn is_image<R: ReadAt + ?Sized>(file: &R) -> bool {
    let image = || -> Option<bool> {
        let dos = file.read_at(0, 64)?;
        if dos.get(..2)? != b"MZ" {
            return Some(false);
        }
        let nt_offset = u32_at(&dos, 0x3C)?;
        if nt_offset > MAX_NT_OFFSET {
            return Some(false);
        }
        // La firma (4 bytes), la cabecera de archivo (20) y el tipo de la opcional (2).
        let nt = file.read_at(u64::from(nt_offset), 26)?;
        Some(nt.get(..4)? == b"PE\0\0" && matches!(u16_at(&nt, 24)?, 0x10B | 0x20B))
    };
    image().unwrap_or(false)
}

/// Los bytes del recurso de versión de un ejecutable; `None` si no tiene, si no es un
/// ejecutable o si algo no cuadra.
pub(crate) fn version_resource<R: ReadAt + ?Sized>(file: &R) -> Option<Vec<u8>> {
    resource(
        file,
        ResourceId::Number(RT_VERSION),
        ResourceId::Number(VS_VERSION_INFO),
    )
}

/// Los bytes de la configuración MUI de un ejecutable o de su `.mui` (tipo `MUI`, número 1):
/// dice si es el programa o su traducción y trae la suma que los liga.
pub(crate) fn mui_config<R: ReadAt + ?Sized>(file: &R) -> Option<Vec<u8>> {
    resource(
        file,
        ResourceId::Name(RT_MUI),
        ResourceId::Number(MUI_CONFIG),
    )
}

/// Los bytes del recurso `kind`/`name` (el primer idioma) de un ejecutable.
fn resource<R: ReadAt + ?Sized>(file: &R, kind: ResourceId, name: ResourceId) -> Option<Vec<u8>> {
    let dos = file.read_at(0, 64)?;
    if dos.get(..2)? != b"MZ" {
        return None;
    }
    let nt_offset = u32_at(&dos, 0x3C)?;
    if nt_offset > MAX_NT_OFFSET {
        return None;
    }
    let nt_offset = u64::from(nt_offset);
    let nt = file.read_at(nt_offset, 24)?;
    if nt.get(..4)? != b"PE\0\0" {
        return None;
    }
    let section_count = usize::from(u16_at(&nt, 6)?);
    let optional_size = u16_at(&nt, 20)?;
    if section_count > MAX_SECTIONS {
        return None;
    }
    let optional = file.read_at(nt_offset + 24, usize::from(optional_size))?;
    // Dónde están el número de directorios de datos y el primero, según sea PE32 o PE32+.
    let (count_at, directories_at) = match u16_at(&optional, 0)? {
        0x10B => (92, 96),
        0x20B => (108, 112),
        _ => return None,
    };
    if u32_at(&optional, count_at)? <= 2 {
        return None;
    }
    let resource_rva = u32_at(&optional, directories_at + 16)?;
    let resource_size = u32_at(&optional, directories_at + 20)?;
    if resource_rva == 0 || resource_size == 0 {
        return None;
    }
    let table = file.read_at(
        nt_offset + 24 + u64::from(optional_size),
        section_count * 40,
    )?;
    let sections = table
        .as_chunks::<40>()
        .0
        .iter()
        .map(|s| {
            Some(Section {
                virtual_size: u32_at(s, 8)?,
                virtual_address: u32_at(s, 12)?,
                raw_size: u32_at(s, 16)?,
                raw_pointer: u32_at(s, 20)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let image = Image {
        sections,
        size_of_headers: u32_at(&optional, 60)?,
    };
    let resources = Resources {
        file,
        image: &image,
        rva: resource_rva,
        size: resource_size,
    };
    let by_name = subdirectory(resources.find(0, kind)?)?;
    let by_language = subdirectory(resources.find(by_name, name)?)?;
    let entry = resources.read(leaf(resources.first(by_language)?)?, 16)?;
    let data_rva = u32_at(&entry, 0)?;
    let data_size = u32_at(&entry, 4)?;
    if data_size == 0 || data_size > MAX_RESOURCE {
        return None;
    }
    let position = image.offset(data_rva, data_size)?;
    file.read_at(position, usize::try_from(data_size).ok()?)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Un PE32+ mínimo con una sección `.rsrc` que solo tiene `resource` como `RT_VERSION`/1/
    /// idioma 0x0409. La sección empieza en la RVA 0x1000 y en la posición 0x200 del archivo.
    pub(crate) fn tiny_pe(resource: &[u8]) -> Vec<u8> {
        const SECTION_RVA: u32 = 0x1000;
        const SECTION_RAW: usize = 0x200;
        let mut rsrc = Vec::new();
        let dir = |rsrc: &mut Vec<u8>, id: u32, data: u32| {
            rsrc.extend([0u8; 12]);
            rsrc.extend(0u16.to_le_bytes()); // sin nombres
            rsrc.extend(1u16.to_le_bytes()); // una entrada por número
            rsrc.extend(id.to_le_bytes());
            rsrc.extend(data.to_le_bytes());
        };
        dir(&mut rsrc, RT_VERSION, HIGH_BIT | 24); // raíz → directorio de nombres
        dir(&mut rsrc, VS_VERSION_INFO, HIGH_BIT | 48); // nombres → directorio de idiomas
        dir(&mut rsrc, 0x0409, 72); // idiomas → hoja
        let data_rva = SECTION_RVA + 88;
        rsrc.extend(data_rva.to_le_bytes());
        rsrc.extend(u32::try_from(resource.len()).unwrap().to_le_bytes());
        rsrc.extend([0u8; 8]); // página de códigos y reservado
        assert_eq!(rsrc.len(), 88);
        rsrc.extend(resource);

        let mut pe = vec![0u8; SECTION_RAW];
        pe[..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        let file_header = 0x44;
        pe[file_header + 2..file_header + 4].copy_from_slice(&1u16.to_le_bytes()); // secciones
        pe[file_header + 16..file_header + 18].copy_from_slice(&240u16.to_le_bytes()); // opcional
        let optional = file_header + 20;
        pe[optional..optional + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        pe[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes()); // cabeceras
        pe[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes()); // directorios
        let resource_dir = optional + 112 + 16;
        pe[resource_dir..resource_dir + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
        let rsrc_len = u32::try_from(rsrc.len()).unwrap();
        pe[resource_dir + 4..resource_dir + 8].copy_from_slice(&rsrc_len.to_le_bytes());
        let section = optional + 240;
        pe[section..section + 5].copy_from_slice(b".rsrc");
        pe[section + 8..section + 12].copy_from_slice(&rsrc_len.to_le_bytes());
        pe[section + 12..section + 16].copy_from_slice(&SECTION_RVA.to_le_bytes());
        pe[section + 16..section + 20].copy_from_slice(&rsrc_len.to_le_bytes());
        pe[section + 20..section + 24].copy_from_slice(&(SECTION_RAW as u32).to_le_bytes());
        pe.extend(rsrc);
        pe
    }

    #[test]
    fn se_encuentra_el_recurso_de_version() {
        let pe = tiny_pe(b"VERSION!");
        assert_eq!(
            version_resource(pe.as_slice()).as_deref(),
            Some(&b"VERSION!"[..])
        );
    }

    #[test]
    fn una_imagen_pe_se_reconoce() {
        assert!(is_image(tiny_pe(b"x").as_slice()));
        let mut pe32 = tiny_pe(b"x");
        pe32[0x44 + 20..0x44 + 22].copy_from_slice(&0x10Bu16.to_le_bytes());
        assert!(is_image(pe32.as_slice()));
    }

    #[test]
    fn lo_que_no_es_una_imagen_pe_no_se_reconoce() {
        assert!(!is_image(&b""[..]));
        assert!(!is_image(&b"MZ"[..]));
        assert!(!is_image(&[0u8; 4096][..]));
        assert!(!is_image(&b"[boot loader]\r\ntimeout=30\r\n"[..]));
        let mut pe = tiny_pe(b"x");
        pe[0x40] = b'X'; // firma PE rota
        assert!(!is_image(pe.as_slice()));
        let mut pe = tiny_pe(b"x");
        pe[0x44 + 20..0x44 + 22].copy_from_slice(&0x107u16.to_le_bytes()); // ROM, no PE32
        assert!(!is_image(pe.as_slice()));
        let mut pe = tiny_pe(b"x");
        pe[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes()); // e_lfanew fuera de límite
        assert!(!is_image(pe.as_slice()));
        let pe = tiny_pe(b"x");
        assert!(
            !is_image(&pe[..0x40 + 25]),
            "cortado antes del tipo de la cabecera opcional"
        );
    }

    #[test]
    fn lo_que_no_es_un_ejecutable_no_tiene_recurso() {
        assert_eq!(version_resource(&b""[..]), None);
        assert_eq!(version_resource(&b"MZ"[..]), None);
        assert_eq!(version_resource(&[0u8; 4096][..]), None);
        let mut pe = tiny_pe(b"x");
        pe[0x40] = b'X'; // firma PE rota
        assert_eq!(version_resource(pe.as_slice()), None);
    }

    #[test]
    fn un_ejecutable_mal_formado_no_da_recurso_ni_un_panico() {
        let good = tiny_pe(b"VERSION!");
        // Cualquier archivo cortado, y cada byte de las cabeceras y del directorio cambiado a
        // 0xFF: nunca un pánico ni una lectura fuera del archivo.
        for len in 0..good.len() {
            let _ = version_resource(&good[..len]);
        }
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] = 0xFF;
            let _ = version_resource(bad.as_slice());
        }
    }

    #[test]
    fn los_datos_tienen_que_caer_dentro_de_su_seccion() {
        let mut pe = tiny_pe(b"VERSION!");
        // El tamaño del recurso dice 4 GiB: fuera de la sección.
        let size_at = 0x200 + 72 + 4;
        pe[size_at..size_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(version_resource(pe.as_slice()), None);
    }

    /// Un PE como [`tiny_pe`], pero con el recurso bajo el tipo con nombre `type_name`.
    fn tiny_pe_named(type_name: &str, resource: &[u8]) -> Vec<u8> {
        let mut pe = tiny_pe(resource);
        // La entrada de la raíz pasa a ser con nombre: su nombre va detrás de los datos.
        let rsrc = 0x200;
        let name_offset = u32::try_from(pe.len() - rsrc).unwrap();
        pe[rsrc + 14..rsrc + 16].copy_from_slice(&0u16.to_le_bytes()); // sin números
        pe[rsrc + 12..rsrc + 14].copy_from_slice(&1u16.to_le_bytes()); // un nombre
        pe[rsrc + 16..rsrc + 20].copy_from_slice(&(HIGH_BIT | name_offset).to_le_bytes());
        let units: Vec<u16> = type_name.encode_utf16().collect();
        pe.extend(u16::try_from(units.len()).unwrap().to_le_bytes());
        pe.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        // La sección y el directorio de recursos crecen con el nombre.
        let new_len = u32::try_from(pe.len() - rsrc).unwrap();
        let resource_dir = 0x58 + 112 + 16;
        pe[resource_dir + 4..resource_dir + 8].copy_from_slice(&new_len.to_le_bytes());
        let section = 0x58 + 240;
        pe[section + 8..section + 12].copy_from_slice(&new_len.to_le_bytes());
        pe[section + 16..section + 20].copy_from_slice(&new_len.to_le_bytes());
        pe
    }

    #[test]
    fn el_tipo_con_nombre_mui_se_encuentra_sin_distinguir_mayusculas() {
        let pe = tiny_pe_named("mui", b"CONFIG");
        assert_eq!(mui_config(pe.as_slice()).as_deref(), Some(&b"CONFIG"[..]));
        // No es el recurso de versión, ni otro nombre vale.
        assert_eq!(version_resource(pe.as_slice()), None);
        assert_eq!(mui_config(tiny_pe_named("MUX", b"x").as_slice()), None);
        // Un nombre que dice ser larguísimo no se lee.
        let mut long = tiny_pe_named("MUI", b"x");
        let at = long.len() - 8;
        long[at..at + 2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(mui_config(long.as_slice()), None);
    }

    #[test]
    fn sin_recurso_de_version_no_hay_nada() {
        let mut pe = tiny_pe(b"VERSION!");
        // La raíz dice RT_ICON (3) en vez de RT_VERSION.
        let id_at = 0x200 + 16;
        pe[id_at..id_at + 4].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(version_resource(pe.as_slice()), None);
    }
}
