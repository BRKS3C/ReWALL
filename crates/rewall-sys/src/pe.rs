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
//! (`RT_VERSION` = 16), nombre (`VS_VERSION_INFO` = 1) e idioma, y cada hoja da la dirección
//! virtual (RVA) y el tamaño de los datos.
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

/// Tamaño máximo del recurso de versión. Un `VS_VERSIONINFO` mide como mucho 64 KiB (su
/// longitud es de 16 bits).
pub(crate) const MAX_RESOURCE: u32 = 1 << 20;

/// Lo más que se lee de una vez: el recurso, la cabecera opcional (64 KiB como mucho) o las
/// entradas de un directorio (32 KiB).
const MAX_READ: usize = 1 << 20;

/// Tipo del recurso de versión (`RT_VERSION`) y su número (`VS_VERSION_INFO`).
const RT_VERSION: u32 = 16;
const VS_VERSION_INFO: u32 = 1;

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

    /// El dato de la entrada con el número `id` (no un nombre de texto).
    fn find(&self, offset: u32, id: u32) -> Option<u32> {
        self.entries(offset)?
            .into_iter()
            .find(|&(name, _)| name & HIGH_BIT == 0 && name == id)
            .map(|(_, data)| data)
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

/// Los bytes del recurso de versión de un ejecutable; `None` si no tiene, si no es un
/// ejecutable o si algo no cuadra.
pub(crate) fn version_resource<R: ReadAt + ?Sized>(file: &R) -> Option<Vec<u8>> {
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
    let by_name = subdirectory(resources.find(0, RT_VERSION)?)?;
    let by_language = subdirectory(resources.find(by_name, VS_VERSION_INFO)?)?;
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

    #[test]
    fn sin_recurso_de_version_no_hay_nada() {
        let mut pe = tiny_pe(b"VERSION!");
        // La raíz dice RT_ICON (3) en vez de RT_VERSION.
        let id_at = 0x200 + 16;
        pe[id_at..id_at + 4].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(version_resource(pe.as_slice()), None);
    }
}
