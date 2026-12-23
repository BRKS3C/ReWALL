//! Imagen de 32 bits con alfa, dibujada con GDI y sin cargar Direct2D: la bandeja vive siempre en memoria y
//! tiene que ocupar poco.
//!
//! GDI no escribe el alfa y su suavizado es pobre. El texto se dibuja en blanco sobre negro a [`FINE`] veces
//! su tamaño, se reduce promediando y el resultado se usa como cobertura.

use std::ffi::c_void;

use windows::Win32::Foundation::{COLORREF, RECT};
use windows::Win32::Graphics::Gdi::{
    ANTIALIASED_QUALITY, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CLIP_DEFAULT_PRECIS,
    CreateCompatibleDC, CreateDIBSection, CreateFontW, DEFAULT_CHARSET, DIB_RGB_COLORS, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DeleteDC, DeleteObject,
    DrawTextW, GdiFlush, HBITMAP, HDC, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS, SRCCOPY, SelectObject,
    SetBkMode, SetTextColor, TRANSPARENT,
};
use windows::core::PCWSTR;

use super::ico;

const FINE: i32 = 4;
/// El lado más largo de una imagen: el menú entero a 500 % no llega.
const MAX_SIDE: i32 = 4096;

/// Un color sin premultiplicar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Color(pub u8, pub u8, pub u8, pub u8);

impl Color {
    pub const fn solid(rgb: u32) -> Self {
        let [_, r, g, b] = rgb.to_be_bytes();
        Self(r, g, b, 255)
    }

    pub const fn with_alpha(self, alpha: u8) -> Self {
        Self(self.0, self.1, self.2, alpha)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Align {
    Left,
    Center,
}

pub(super) struct Canvas {
    dc: HDC,
    bitmap: HBITMAP,
    previous: HGDIOBJ,
    bits: *mut u32,
    pub width: i32,
    pub height: i32,
}

impl Canvas {
    /// Imagen transparente de `width` x `height` píxeles.
    pub fn new(width: i32, height: i32) -> Option<Self> {
        if !(1..=MAX_SIDE * FINE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
            return None;
        }
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                // Negativo: de arriba abajo.
                biHeight: -height,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut::<c_void>();
        // SAFETY: `info` y `bits` viven durante las llamadas; lo creado se libera en `Drop` o aquí.
        unsafe {
            let dc = CreateCompatibleDC(None);
            if dc.is_invalid() {
                return None;
            }
            let bitmap = match CreateDIBSection(
                None,
                &raw const info,
                DIB_RGB_COLORS,
                &raw mut bits,
                None,
                0,
            ) {
                Ok(bitmap) if !bits.is_null() => bitmap,
                _ => {
                    let _ = DeleteDC(dc);
                    return None;
                }
            };
            let previous = SelectObject(dc, bitmap.into());
            Some(Self {
                dc,
                bitmap,
                previous,
                bits: bits.cast(),
                width,
                height,
            })
        }
    }

    pub fn pixels(&self) -> &[u32] {
        // SAFETY: la sección tiene `width * height` píxeles de 4 bytes y vive tanto como `self`; con
        // `GdiFlush`, GDI ha terminado de escribir en ella.
        unsafe {
            let _ = GdiFlush();
            std::slice::from_raw_parts(self.bits, (self.width * self.height) as usize)
        }
    }

    fn pixels_mut(&mut self) -> &mut [u32] {
        // SAFETY: como en `pixels`, y `&mut self` impide otra referencia a ellos.
        unsafe {
            let _ = GdiFlush();
            std::slice::from_raw_parts_mut(self.bits, (self.width * self.height) as usize)
        }
    }

    /// Pone encima del píxel un color premultiplicado.
    fn over(&mut self, x: i32, y: i32, top: [u8; 4]) {
        if x < 0 || y < 0 || x >= self.width || y >= self.height {
            return;
        }
        let index = (y * self.width + x) as usize;
        let pixel = &mut self.pixels_mut()[index];
        let under = pixel.to_le_bytes();
        let rest = 255 - u32::from(top[3]);
        let mixed: [u8; 4] = std::array::from_fn(|i| {
            let value = u32::from(top[i]) + (u32::from(under[i]) * rest + 127) / 255;
            u8::try_from(value).unwrap_or(255)
        });
        *pixel = u32::from_le_bytes(mixed);
    }

    /// Mezcla `color` con la cobertura dada, de 0 a 1.
    fn blend(&mut self, x: i32, y: i32, color: Color, coverage: f32) {
        if coverage <= 0.0 {
            return;
        }
        let alpha = f32::from(color.3) / 255.0 * coverage.min(1.0);
        let scaled = |v: u8| (f32::from(v) * alpha).round() as u8;
        let top = [
            scaled(color.2),
            scaled(color.1),
            scaled(color.0),
            (255.0 * alpha).round() as u8,
        ];
        self.over(x, y, top);
    }

    pub fn fill(&mut self, color: Color) {
        let scaled = |v: u8| (u32::from(v) * u32::from(color.3) / 255) as u8;
        let value =
            u32::from_le_bytes([scaled(color.2), scaled(color.1), scaled(color.0), color.3]);
        self.pixels_mut().fill(value);
    }

    /// Rectángulo de esquinas redondeadas, con el borde suavizado.
    pub fn rounded(&mut self, x: f32, y: f32, w: f32, h: f32, radius: f32, color: Color) {
        let (cx, cy) = (x + w / 2.0, y + h / 2.0);
        for py in y.floor() as i32..(y + h).ceil() as i32 {
            for px in x.floor() as i32..(x + w).ceil() as i32 {
                let dx = (px as f32 + 0.5 - cx).abs() - (w / 2.0 - radius);
                let dy = (py as f32 + 0.5 - cy).abs() - (h / 2.0 - radius);
                let distance = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - radius;
                self.blend(px, py, color, 0.5 - distance);
            }
        }
    }

    /// La imagen de un `.ico` más cercana a `size`, con su esquina en `x`, `y`.
    pub fn icon(&mut self, file: &[u8], size: u32, x: i32, y: i32) {
        let Some(entry) = ico::best(file, size) else {
            return;
        };
        let Some(pixels) = ico::pixels(&entry) else {
            return;
        };
        let side = entry.size as i32;
        for (index, pixel) in pixels.iter().enumerate() {
            let index = index as i32;
            self.over(x + index % side, y + index / side, pixel.to_le_bytes());
        }
    }

    /// Una línea de texto, centrada en vertical en la caja; si no cabe, acaba en «…».
    pub fn text(&mut self, text: &str, font: &Font, area: RECT, align: Align, color: Color) {
        let (w, h) = (area.right - area.left, area.bottom - area.top);
        let Some(large) = Canvas::new(w * FINE, h * FINE) else {
            return;
        };
        let mut text: Vec<u16> = text.encode_utf16().collect();
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: w * FINE,
            bottom: h * FINE,
        };
        let format = if align == Align::Center {
            DT_CENTER
        } else {
            DT_LEFT
        };
        // SAFETY: `text` y `rect` viven durante la llamada; la fuente se quita del DC antes de volver.
        unsafe {
            let previous = SelectObject(large.dc, font.0.into());
            SetBkMode(large.dc, TRANSPARENT);
            SetTextColor(large.dc, COLORREF(0x00FF_FFFF));
            DrawTextW(
                large.dc,
                &mut text,
                &raw mut rect,
                format | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS,
            );
            SelectObject(large.dc, previous);
        }
        let width = large.width;
        let pixels = large.pixels();
        let total = (FINE * FINE * 255) as f32;
        for y in 0..h {
            for x in 0..w {
                let mut sum = 0;
                for row in 0..FINE {
                    let start = ((y * FINE + row) * width + x * FINE) as usize;
                    sum += pixels[start..start + FINE as usize]
                        .iter()
                        .map(|p| (p >> 8) & 0xFF)
                        .sum::<u32>();
                }
                self.blend(area.left + x, area.top + y, color, sum as f32 / total);
            }
        }
    }

    /// Copia la imagen, con su alfa, en `target`.
    pub fn copy_to(&self, target: HDC) {
        // SAFETY: los dos DC están vivos y la copia se recorta sola.
        unsafe {
            let _ = BitBlt(
                target,
                0,
                0,
                self.width,
                self.height,
                Some(self.dc),
                0,
                0,
                SRCCOPY,
            );
        }
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        // SAFETY: se crearon en `new` y nadie más los guarda.
        unsafe {
            SelectObject(self.dc, self.previous);
            let _ = DeleteObject(self.bitmap.into());
            let _ = DeleteDC(self.dc);
        }
    }
}

/// Fuente de GDI, ya ampliada [`FINE`] veces.
pub(super) struct Font(HFONT);

impl Font {
    /// `size` en píxeles. GDI cambia sola una familia que no existe por otra, así que hay que pedir la que sí
    /// está en este Windows.
    pub fn new(family: PCWSTR, size: f32, weight: i32) -> Self {
        // SAFETY: `family` es una cadena estática terminada en cero.
        Self(unsafe {
            CreateFontW(
                -(size * FINE as f32).round() as i32,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                ANTIALIASED_QUALITY,
                0,
                family,
            )
        })
    }
}

impl Drop for Font {
    fn drop(&mut self) {
        // SAFETY: la fuente es nuestra y no está seleccionada en ningún DC.
        unsafe {
            let _ = DeleteObject(self.0.into());
        }
    }
}
