//! Los colores del menú según Windows: claro u oscuro, y contraste alto.

use windows::Win32::Foundation::LPARAM;
use windows::Win32::Graphics::Gdi::{
    COLOR_GRAYTEXT, COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT, COLOR_MENU, COLOR_MENUTEXT,
    CreateCompatibleDC, DEFAULT_CHARSET, DeleteDC, EnumFontFamiliesExW, GetSysColor, LOGFONTW,
    SYS_COLOR_INDEX, TEXTMETRICW,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows::Win32::UI::WindowsAndMessaging::{
    SPI_GETHIGHCONTRAST, SPI_GETSCREENREADER, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
    SystemParametersInfoW,
};
use windows::core::{PCWSTR, w};

use super::canvas::Color;

/// Los colores con los que se pinta el menú.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Palette {
    pub dark: bool,
    /// Lo que va encima del acrílico, o el fondo entero si no lo hay.
    pub background: Color,
    pub background_alpha: u8,
    pub text: Color,
    pub text_2: Color,
    pub disabled: Color,
    pub line: Color,
    pub hover: Color,
    /// El texto de la fila marcada.
    pub hover_text: Color,
}

impl Palette {
    pub fn of(dark: bool) -> Self {
        if dark {
            let text = Color::solid(0x00FF_FFFF);
            Self {
                dark,
                background: Color::solid(0x002C_2C2C),
                // El acrílico solo deja pasar demasiado: se tiñe por encima, como hace WinUI.
                background_alpha: 0x99,
                text,
                text_2: Color::solid(0x00CF_CFCF),
                disabled: text.with_alpha(0x5C),
                line: text.with_alpha(0x17),
                hover: text.with_alpha(0x14),
                hover_text: text,
            }
        } else {
            let text = Color::solid(0x001A_1A1A);
            Self {
                dark,
                background: Color::solid(0x00F9_F9F9),
                background_alpha: 0xD0,
                text,
                text_2: Color::solid(0x005C_5C5C),
                disabled: text.with_alpha(0x5C),
                line: text.with_alpha(0x1F),
                hover: text.with_alpha(0x12),
                hover_text: text,
            }
        }
    }

    /// Los de contraste alto, que son los del usuario y sin transparencias.
    fn high_contrast() -> Self {
        let color = |index: SYS_COLOR_INDEX| {
            // SAFETY: una consulta sin punteros. Windows da `0x00BBGGRR`.
            let [r, g, b, _] = unsafe { GetSysColor(index) }.to_le_bytes();
            Color(r, g, b, 255)
        };
        Self {
            dark: false,
            background: color(COLOR_MENU),
            background_alpha: 255,
            text: color(COLOR_MENUTEXT),
            text_2: color(COLOR_MENUTEXT),
            disabled: color(COLOR_GRAYTEXT),
            line: color(COLOR_MENUTEXT),
            hover: color(COLOR_HIGHLIGHT),
            hover_text: color(COLOR_HIGHLIGHTTEXT),
        }
    }

    /// Los de ahora: los de las aplicaciones (claro u oscuro) o los de contraste alto.
    pub fn current() -> (Self, bool) {
        if high_contrast_on() {
            (Self::high_contrast(), false)
        } else {
            (Self::of(apps_dark()), true)
        }
    }
}

pub(super) fn apps_dark() -> bool {
    let mut value = 1u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: clave predefinida, textos fijos y una salida del tamaño que se declara; solo un REG_DWORD.
    let code = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    code.is_ok() && value == 0
}

pub(super) fn high_contrast_on() -> bool {
    let mut info = HIGHCONTRASTW {
        cbSize: size_of::<HIGHCONTRASTW>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` dice su tamaño y vive durante la llamada.
    let done = unsafe {
        SystemParametersInfoW(
            SPI_GETHIGHCONTRAST,
            info.cbSize,
            Some((&raw mut info).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    done.is_ok() && info.dwFlags.0 & HCF_HIGHCONTRASTON.0 != 0
}

/// Si hay un lector de pantalla en marcha.
pub(super) fn screen_reader() -> bool {
    let mut on = windows::core::BOOL(0);
    // SAFETY: `on` es una salida válida durante la llamada.
    let done = unsafe {
        SystemParametersInfoW(
            SPI_GETSCREENREADER,
            0,
            Some((&raw mut on).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    done.is_ok() && on.as_bool()
}

pub(super) fn has_font(family: PCWSTR) -> bool {
    extern "system" fn one(
        _: *const LOGFONTW,
        _: *const TEXTMETRICW,
        _: u32,
        found: LPARAM,
    ) -> i32 {
        // SAFETY: `found` es la dirección de `has`, viva durante `EnumFontFamiliesExW`.
        unsafe { *(found.0 as *mut bool) = true };
        0
    }
    let mut has = false;
    let mut font = LOGFONTW {
        lfCharSet: DEFAULT_CHARSET,
        ..Default::default()
    };
    // SAFETY: `family` es una cadena fija terminada en cero de menos de 32 letras; `font` y `has` viven
    // durante la llamada, y el DC se borra aquí.
    unsafe {
        for (to, from) in font.lfFaceName.iter_mut().zip(family.as_wide()) {
            *to = *from;
        }
        let dc = CreateCompatibleDC(None);
        EnumFontFamiliesExW(
            dc,
            &raw const font,
            Some(one),
            LPARAM(&raw mut has as isize),
            0,
        );
        let _ = DeleteDC(dc);
    }
    has
}

/// Las fuentes de Windows 11, o las de Windows 10.
#[derive(Clone, Copy)]
pub(super) struct Families {
    pub text: PCWSTR,
    pub small: PCWSTR,
    pub strong: PCWSTR,
    pub icons: PCWSTR,
}

impl Families {
    pub fn current() -> Self {
        let icons = if has_font(w!("Segoe Fluent Icons")) {
            w!("Segoe Fluent Icons")
        } else {
            w!("Segoe MDL2 Assets")
        };
        if has_font(w!("Segoe UI Variable Text")) {
            Self {
                text: w!("Segoe UI Variable Text"),
                small: w!("Segoe UI Variable Small"),
                strong: w!("Segoe UI Variable Text Semibold"),
                icons,
            }
        } else {
            Self {
                text: w!("Segoe UI"),
                small: w!("Segoe UI"),
                strong: w!("Segoe UI Semibold"),
                icons,
            }
        }
    }
}
