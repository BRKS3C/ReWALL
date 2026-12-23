//! Lo que la ventana (D18) necesita de Windows: cómo pintarse, las horas como las escribe el usuario, y una
//! ventana oculta por la que otro `rewall-ui` le pide que enseñe un bloqueo en lugar de abrir otra.
//!
//! Cualquier programa de la sesión puede mandarle ese mensaje (N2): solo lleva el número de un bloqueo, y el
//! servicio decide si este usuario puede verlo.

use std::cell::RefCell;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;
use std::path::PathBuf;
use std::rc::Rc;

use windows::Win32::Foundation::{FILETIME, HWND, LPARAM, LRESULT, RECT, SYSTEMTIME, WPARAM};
use windows::Win32::Globalization::{
    DATE_SHORTDATE, GetDateFormatEx, GetTimeFormatEx, TIME_NOSECONDS,
};
use windows::Win32::Graphics::Dwm::{
    DWMSBT_MAINWINDOW, DWMSBT_NONE, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR,
    DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWINDOWATTRIBUTE,
    DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    COLOR_HIGHLIGHT, COLOR_HIGHLIGHTTEXT, COLOR_HOTLIGHT, COLOR_WINDOW, COLOR_WINDOWTEXT,
    GetMonitorInfoW, GetSysColor, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
    SYS_COLOR_INDEX,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTimeEx};
use windows::Win32::UI::Controls::MARGINS;
use windows::Win32::UI::Shell::{FOLDERID_LocalAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, DestroyWindow, FindWindowW,
    GetWindowRect, GetWindowThreadProcessId, IsIconic, PostMessageW, RegisterClassExW, SW_MAXIMIZE,
    SW_RESTORE, SetForegroundWindow, ShowWindow, WM_APP, WM_SETTINGCHANGE, WM_SYSCOLORCHANGE,
    WNDCLASSEXW, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::{HSTRING, PCWSTR, w};

use super::theme;

/// La clase de la ventana oculta de la ventana de ReWALL.
pub const WINDOW_CLASS: &str = "ReWALL.Window";

const OPEN: u32 = WM_APP + 1;

/// Lo que llega a la ventana oculta.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEvent {
    /// Que se ponga delante, con ese bloqueo elegido si dice alguno.
    Open(Option<u64>),
    /// Puede que haya cambiado el tema o el contraste.
    Appearance,
}

type Handler = Rc<dyn Fn(HostEvent)>;

thread_local!(static HANDLER: RefCell<Option<Handler>> = const { RefCell::new(None) });

/// La ventana oculta, que atiende el hilo que la crea mientras corre su bucle de mensajes.
pub struct WindowHost(HWND);

impl WindowHost {
    pub fn create(class: &str, on: impl Fn(HostEvent) + 'static) -> std::io::Result<Self> {
        let name = HSTRING::from(class);
        // SAFETY: textos que viven durante las llamadas y una función de ventana con la firma que pide
        // `WNDPROC`. Registrar la clase dos veces falla, y la segunda vez sirve la primera.
        let hwnd = unsafe {
            let instance = GetModuleHandleW(None)?;
            let class = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(proc),
                hInstance: instance.into(),
                lpszClassName: PCWSTR(name.as_ptr()),
                ..Default::default()
            };
            RegisterClassExW(&raw const class);
            // Oculta pero de nivel superior: una solo de mensajes no recibe los cambios de tema.
            CreateWindowExW(
                WS_EX_TOOLWINDOW,
                &name,
                w!("ReWALL"),
                WS_POPUP,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(instance.into()),
                None,
            )?
        };
        HANDLER.with(|handler| *handler.borrow_mut() = Some(Rc::new(on)));
        Ok(Self(hwnd))
    }
}

impl Drop for WindowHost {
    fn drop(&mut self) {
        HANDLER.with(|handler| handler.borrow_mut().take());
        // SAFETY: la creó este hilo (`WindowHost` no es `Send`) y nadie más la destruye.
        let _ = unsafe { DestroyWindow(self.0) };
    }
}

extern "system" fn proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let event = match message {
        OPEN => Some(HostEvent::Open((wparam.0 == 1).then_some(lparam.0 as u64))),
        WM_SETTINGCHANGE | WM_SYSCOLORCHANGE => Some(HostEvent::Appearance),
        _ => None,
    };
    if let Some(event) = event {
        let handler = HANDLER.with(|handler| handler.borrow().clone());
        if let Some(handler) = handler {
            handler(event);
        }
    }
    // SAFETY: se le pasan los mismos argumentos que da Windows.
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

/// Pide a la ventana que ya hay en esta sesión que se ponga delante con ese bloqueo. `false` si no hay
/// ninguna.
pub fn ask_window(class: &str, block: Option<u64>) -> bool {
    let class = HSTRING::from(class);
    // SAFETY: el nombre de la clase vive durante la llamada; los mensajes no llevan punteros.
    unsafe {
        let Ok(hwnd) = FindWindowW(&class, None) else {
            return false;
        };
        let mut process = 0;
        GetWindowThreadProcessId(hwnd, Some(&raw mut process));
        allow_foreground(process);
        let (has, id) = block.map_or((0, 0), |id| (1, id as isize));
        PostMessageW(Some(hwnd), OPEN, WPARAM(has), LPARAM(id)).is_ok()
    }
}

/// Deja que ese proceso se ponga delante: Windows solo se lo permite si este puede.
pub fn allow_foreground(process: u32) {
    // SAFETY: sin punteros; si no se puede, no pasa nada.
    let _ = unsafe { AllowSetForegroundWindow(process) };
}

/// Restaura la ventana y la pone delante.
pub fn bring_to_front(hwnd: isize) {
    let hwnd = HWND(hwnd as *mut core::ffi::c_void);
    // SAFETY: sin punteros; con un `HWND` que ya no existe, fallan sin más.
    unsafe {
        if IsIconic(hwnd).as_bool() {
            let _ = ShowWindow(hwnd, SW_RESTORE);
        }
        let _ = SetForegroundWindow(hwnd);
    }
}

/// Si la ventana no cabe en su pantalla (con escalas grandes), la maximiza.
pub fn fit_to_screen(hwnd: isize) {
    let hwnd = HWND(hwnd as *mut core::ffi::c_void);
    let mut window = RECT::default();
    let mut monitor = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: salidas que viven durante las llamadas y dicen su tamaño.
    unsafe {
        if GetWindowRect(hwnd, &raw mut window).is_err() {
            return;
        }
        let screen = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        if !GetMonitorInfoW(screen, &raw mut monitor).as_bool() {
            return;
        }
        let work = monitor.rcWork;
        if window.right - window.left > work.right - work.left
            || window.bottom - window.top > work.bottom - work.top
        {
            let _ = ShowWindow(hwnd, SW_MAXIMIZE);
        }
    }
}

/// Un color de Windows: rojo, verde y azul.
pub type Rgb = [u8; 3];

/// Los colores que el usuario eligió para el contraste alto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighContrast {
    pub window: Rgb,
    pub text: Rgb,
    pub highlight: Rgb,
    pub highlight_text: Rgb,
    pub link: Rgb,
}

/// Cómo pintarse ahora.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appearance {
    /// Las aplicaciones van en oscuro.
    pub dark: bool,
    pub high_contrast: Option<HighContrast>,
    /// La letra para datos técnicos (D25), la de texto y la de iconos, de las que hay en este PC.
    pub mono: &'static str,
    pub text: &'static str,
    pub icons: &'static str,
}

pub fn appearance() -> Appearance {
    let color = |index: SYS_COLOR_INDEX| {
        // SAFETY: una consulta sin punteros. Windows da `0x00BBGGRR`.
        let [r, g, b, _] = unsafe { GetSysColor(index) }.to_le_bytes();
        [r, g, b]
    };
    let high_contrast = theme::high_contrast_on().then(|| HighContrast {
        window: color(COLOR_WINDOW),
        text: color(COLOR_WINDOWTEXT),
        highlight: color(COLOR_HIGHLIGHT),
        highlight_text: color(COLOR_HIGHLIGHTTEXT),
        link: color(COLOR_HOTLIGHT),
    });
    let font = |family: PCWSTR, name: &'static str, other: &'static str| {
        if theme::has_font(family) { name } else { other }
    };
    Appearance {
        dark: theme::apps_dark(),
        high_contrast,
        mono: font(w!("Cascadia Mono"), "Cascadia Mono", "Consolas"),
        text: font(
            w!("Segoe UI Variable Text"),
            "Segoe UI Variable Text",
            "Segoe UI",
        ),
        icons: font(
            w!("Segoe Fluent Icons"),
            "Segoe Fluent Icons",
            "Segoe MDL2 Assets",
        ),
    }
}

/// La barra de título de una ventana: clara u oscura y, en Windows 11, de estos colores (fondo, texto y
/// borde). `None`: los de Windows.
pub fn style_title_bar(hwnd: isize, dark: bool, colors: Option<[Rgb; 3]>) {
    /// `DWMWA_COLOR_DEFAULT`.
    const DEFAULT: u32 = 0xFFFF_FFFF;
    let hwnd = HWND(hwnd as *mut core::ffi::c_void);
    let set = |attribute: DWMWINDOWATTRIBUTE, value: u32| {
        // SAFETY: `value` es un `BOOL` o un `COLORREF` de 4 bytes, el tamaño que se declara, y DWM lo
        // copia. Donde no exista el atributo (Windows 10), falla sin más.
        let _ = unsafe { DwmSetWindowAttribute(hwnd, attribute, (&raw const value).cast(), 4) };
    };
    set(DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(dark));
    let bgr = |[r, g, b]: Rgb| u32::from_le_bytes([r, g, b, 0]);
    let attributes = [DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_BORDER_COLOR];
    for (i, attribute) in attributes.into_iter().enumerate() {
        set(attribute, colors.map_or(DEFAULT, |colors| bgr(colors[i])));
    }
}

/// El material Mica de Windows 11 detrás de toda la ventana, o quitarlo. `false` si no se puede (Windows 10, o
/// Windows 11 anterior a 22H2): entonces la ventana pinta un fondo liso.
pub fn set_mica(hwnd: isize, on: bool) -> bool {
    let hwnd = HWND(hwnd as *mut core::ffi::c_void);
    let backdrop = if on { DWMSBT_MAINWINDOW } else { DWMSBT_NONE };
    let edge = if on { -1 } else { 0 };
    let margins = MARGINS {
        cxLeftWidth: edge,
        cxRightWidth: edge,
        cyTopHeight: edge,
        cyBottomHeight: edge,
    };
    // SAFETY: `backdrop` es un `DWM_SYSTEMBACKDROP_TYPE` de 4 bytes, el tamaño que se declara, y `margins`
    // vive durante la llamada; DWM copia los dos. Con un `HWND` que no existe o sin el atributo, fallan.
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            (&raw const backdrop).cast(),
            size_of_val(&backdrop) as u32,
        )
        .is_ok()
            && DwmExtendFrameIntoClientArea(hwnd, &raw const margins).is_ok()
    }
}

/// `%LOCALAPPDATA%` del usuario, preguntado a Windows y no a las variables de entorno.
pub fn local_app_data() -> Option<PathBuf> {
    // SAFETY: sin punteros de entrada; si va bien, devuelve un texto terminado en cero que se libera aquí.
    unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_LocalAppData, KF_FLAG_DEFAULT, None).ok()?;
        let folder = PathBuf::from(OsString::from_wide(path.as_wide()));
        CoTaskMemFree(Some(path.0.cast_const().cast()));
        Some(folder)
    }
}

/// Una hora de Windows (centenas de nanosegundos desde 1601, UTC) como la escribe el usuario, sin segundos:
/// la hora sola si es de hoy y, si no, con la fecha corta delante. `None` si no es una hora.
pub fn local_time(ticks: u64) -> Option<String> {
    let file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let (mut utc, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    // SAFETY: entradas y salidas que viven durante las llamadas; sin zona, la del usuario.
    unsafe {
        FileTimeToSystemTime(&raw const file, &raw mut utc).ok()?;
        SystemTimeToTzSpecificLocalTimeEx(None, &raw const utc, &raw mut local).ok()?;
    }
    let mut date = [0u16; 64];
    let mut time = [0u16; 64];
    // SAFETY: `local` vive durante las llamadas y las salidas dicen su tamaño. Sin nombre de
    // configuración regional ni formato, los del usuario.
    let (days, hours) = unsafe {
        (
            GetDateFormatEx(
                PCWSTR::null(),
                DATE_SHORTDATE,
                Some(&raw const local),
                PCWSTR::null(),
                Some(&mut date),
                PCWSTR::null(),
            ),
            GetTimeFormatEx(
                PCWSTR::null(),
                TIME_NOSECONDS,
                Some(&raw const local),
                PCWSTR::null(),
                Some(&mut time),
            ),
        )
    };
    let text = |buffer: &[u16], written: i32| {
        let length = usize::try_from(written).ok()?.checked_sub(1)?;
        Some(String::from_utf16_lossy(buffer.get(..length)?))
    };
    let time = text(&time, hours)?;
    // SAFETY: sin punteros de entrada; devuelve la estructura.
    let now = unsafe { GetLocalTime() };
    let today = (local.wYear, local.wMonth, local.wDay) == (now.wYear, now.wMonth, now.wDay);
    if today {
        return Some(time);
    }
    Some(format!("{} {time}", text(&date, days)?))
}

#[cfg(test)]
mod tests {
    use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, MSG, PM_REMOVE, PeekMessageW};

    use super::*;

    fn pump() {
        let mut message = MSG::default();
        // SAFETY: `message` vive durante las llamadas.
        unsafe {
            while PeekMessageW(&raw mut message, None, 0, 0, PM_REMOVE).as_bool() {
                DispatchMessageW(&raw const message);
            }
        }
    }

    #[test]
    fn el_numero_llega_a_la_ventana_que_ya_esta_abierta() {
        let class = format!("ReWALL.Test.Window.{}", std::process::id());
        assert!(!ask_window(&class, Some(1)), "aún no hay ventana");
        let got: Rc<RefCell<Vec<HostEvent>>> = Rc::default();
        let seen = Rc::clone(&got);
        let host = WindowHost::create(&class, move |event| {
            if matches!(event, HostEvent::Open(_)) {
                seen.borrow_mut().push(event);
            }
        })
        .expect("se crea");
        for block in [Some(7), Some(u64::MAX), None] {
            assert!(ask_window(&class, block));
        }
        pump();
        assert_eq!(
            *got.borrow(),
            [
                HostEvent::Open(Some(7)),
                HostEvent::Open(Some(u64::MAX)),
                HostEvent::Open(None),
            ]
        );
        drop(host);
        assert!(!ask_window(&class, None));
    }

    #[test]
    fn la_carpeta_local_del_usuario_es_la_de_la_variable() {
        let folder = local_app_data().expect("Windows la sabe");
        let variable = std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA");
        assert!(
            folder.as_os_str().eq_ignore_ascii_case(&variable),
            "{folder:?}"
        );
    }

    #[test]
    fn sin_ventana_no_hay_mica() {
        assert!(!set_mica(0, true));
    }

    #[test]
    fn la_hora_de_hoy_va_sin_fecha() {
        let since_1970 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("es despues de 1970");
        let now = (since_1970.as_secs() + 11_644_473_600) * 10_000_000;
        let today = local_time(now).expect("es una hora");
        let past = local_time(now - 3 * 24 * 3600 * 10_000_000).expect("es una hora");
        assert!(
            today.contains(':') && today.len() < past.len(),
            "{today} / {past}"
        );
    }

    #[test]
    fn las_horas_salen_como_las_escribe_el_usuario() {
        // 2026-12-20 12:00:00 UTC.
        let text = local_time(134_266_752_000_000_000).expect("es una hora");
        assert!(text.contains("20") && text.contains(':'), "{text}");
        assert_eq!(local_time(u64::MAX), None);
    }
}
