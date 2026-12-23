//! Leer un `.ico` de memoria: qué tamaños trae y los píxeles de cada uno. Rust seguro.

/// Una de las imágenes de un `.ico`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Entry<'a> {
    /// El ancho, que aquí es también el alto.
    pub size: u32,
    /// Un `BITMAPINFOHEADER` y sus píxeles, o un PNG.
    pub data: &'a [u8],
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    let bytes = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(bytes.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

/// Las imágenes de `file`. Las que se salen del archivo no cuentan.
pub(super) fn entries(file: &[u8]) -> Vec<Entry<'_>> {
    if u16_at(file, 0) != Some(0) || u16_at(file, 2) != Some(1) {
        return Vec::new();
    }
    let count = usize::from(u16_at(file, 4).unwrap_or(0));
    (0..count)
        .filter_map(|index| {
            let at = 6 + index * 16;
            let size = match *file.get(at)? {
                0 => 256,
                size => u32::from(size),
            };
            let length = usize::try_from(u32_at(file, at + 8)?).ok()?;
            let start = usize::try_from(u32_at(file, at + 12)?).ok()?;
            let data = file.get(start..start.checked_add(length)?)?;
            Some(Entry { size, data })
        })
        .collect()
}

/// La de `size`; si no la hay, la siguiente más grande, y si no, la más grande.
pub(super) fn best(file: &[u8], size: u32) -> Option<Entry<'_>> {
    let entries = entries(file);
    entries
        .iter()
        .filter(|entry| entry.size >= size)
        .min_by_key(|entry| entry.size)
        .or_else(|| entries.iter().max_by_key(|entry| entry.size))
        .copied()
}

/// Los píxeles, de arriba abajo, en BGRA con el color ya multiplicado por el alfa. Solo de las de 32 bits
/// sin comprimir, que es como van las de ReWALL hasta 64 px.
pub(super) fn pixels(entry: &Entry<'_>) -> Option<Vec<u32>> {
    let header = usize::try_from(u32_at(entry.data, 0)?).ok()?;
    let width = u32_at(entry.data, 4)?;
    let height = u32_at(entry.data, 8)?;
    let bits = u16_at(entry.data, 14)?;
    let compression = u32_at(entry.data, 16)?;
    // En un icono, el alto cuenta también la máscara.
    if width != entry.size || height != width.checked_mul(2)? || bits != 32 || compression != 0 {
        return None;
    }
    let side = usize::try_from(width).ok()?;
    let length = side.checked_mul(side)?.checked_mul(4)?;
    let body = entry.data.get(header..header.checked_add(length)?)?;
    let mut pixels = Vec::with_capacity(side * side);
    // Van de abajo arriba.
    for row in body.chunks_exact(side * 4).rev() {
        for &[b, g, r, a] in row.as_chunks::<4>().0 {
            let scaled = |c: u8| u8::try_from(u32::from(c) * u32::from(a) / 255).unwrap_or(c);
            pixels.push(u32::from_le_bytes([scaled(b), scaled(g), scaled(r), a]));
        }
    }
    Some(pixels)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICON: &[u8] = include_bytes!("../../../../assets/logo/bandeja-activo.ico");

    #[test]
    fn los_iconos_de_la_bandeja_traen_los_tamanos_de_cada_escala() {
        for file in [
            ICON,
            include_bytes!("../../../../assets/logo/bandeja-bloqueos.ico"),
            include_bytes!("../../../../assets/logo/bandeja-parado.ico"),
        ] {
            // 100, 150 y 200 % del icono (16, 24, 32) y del que va en el menú (32, 48, 64).
            for size in [16, 24, 32, 48, 64] {
                let entry = best(file, size).unwrap();
                assert_eq!(entry.size, size);
                let pixels = pixels(&entry).unwrap();
                assert_eq!(pixels.len(), (size * size) as usize);
                assert!(pixels.iter().any(|p| p >> 24 == 255), "{size}: vacío");
                assert!(
                    pixels.iter().any(|p| p >> 24 == 0),
                    "{size}: sin transparencia"
                );
            }
        }
    }

    #[test]
    fn sin_el_tamano_justo_sale_el_siguiente() {
        assert_eq!(best(ICON, 28).unwrap().size, 32);
        assert_eq!(best(ICON, 17).unwrap().size, 20);
        assert_eq!(best(ICON, 1000).unwrap().size, 256);
    }

    #[test]
    fn un_archivo_cortado_o_falso_no_da_nada_que_se_salga() {
        for length in [0, 3, 6, 21, 22, 100] {
            for entry in entries(&ICON[..length]) {
                assert!(pixels(&entry).is_none());
            }
        }
        assert!(entries(b"no es un icono").is_empty());
        // Un número de imágenes que no cabe.
        let mut fake = ICON[..6].to_vec();
        fake[4] = 255;
        fake[5] = 255;
        assert!(entries(&fake).is_empty());
    }
}
