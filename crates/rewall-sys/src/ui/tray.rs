//! El icono en la bandeja (R16): una ventana oculta que lo pone, lo cambia, lo vuelve a poner si se reinicia
//! el Explorador y abre el menú.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{MONITOR_DEFAULTTOPRIMARY, MonitorFromPoint};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForMonitor, GetSystemMetricsForDpi,
    MDT_EFFECTIVE_DPI, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NIM_SETFOCUS,
    NIM_SETVERSION, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    ChangeWindowMessageFilterEx, CreateIconFromResourceEx, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyWindow, DispatchMessageW, GetMessageW, HICON, KillTimer, LR_DEFAULTCOLOR,
    MSG, MSGFLT_ALLOW, PostMessageW, PostQuitMessage, RegisterClassExW, RegisterWindowMessageW,
    SM_CXSMICON, SetTimer, SetWindowTextW, TranslateMessage, WM_APP, WM_CONTEXTMENU, WM_DESTROY,
    WM_DISPLAYCHANGE, WM_DPICHANGED, WM_LBUTTONDOWN, WM_RBUTTONDOWN, WM_SETTINGCHANGE, WM_TIMER,
    WM_USER, WNDCLASSEXW, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::{HSTRING, w};

use super::menu::{self, MENU_CHOSEN, MENU_CLOSED};
use super::{App, Flow, View, ico};
use crate::ui_setup::{TRAY_CLASS, UNINSTALL_MESSAGE};

const ICON_EVENT: u32 = WM_APP + 1;
const WAKE: u32 = WM_APP + 2;
/// `NIN_SELECT` y `NIN_KEYSELECT`: clic izquierdo, e Intro o Espacio, sobre el icono.
const NIN_SELECT: u32 = WM_USER;
const NIN_KEYSELECT: u32 = WM_USER + 1;
/// Lo que se tarda en volver a intentar poner el icono si la barra de tareas aún no está.
const RETRY_MS: u32 = 2000;
const RETRY_TIMER: usize = 1;

struct Tray {
    app: Rc<dyn App>,
    taskbar_created: u32,
    /// El último botón que se pulsó en el icono fue del ratón.
    mouse: Cell<bool>,
    /// El menú se ha abierto sin ratón: al cerrarlo, el foco vuelve al icono.
    keyboard: Cell<bool>,
}

thread_local!(static TRAY: RefCell<Option<Rc<Tray>>> = const { RefCell::new(None) });

fn current() -> Option<Rc<Tray>> {
    TRAY.with(|tray| tray.borrow().clone())
}

/// Despierta a la bandeja desde otro hilo, para que vuelva a preguntar cómo se ve.
#[derive(Debug, Clone, Copy)]
pub struct Waker(isize);

impl Waker {
    pub fn wake(&self) {
        let hwnd = HWND(self.0 as *mut core::ffi::c_void);
        // SAFETY: un mensaje sin punteros; si la ventana ya no existe, falla sin más.
        let _ = unsafe { PostMessageW(Some(hwnd), WAKE, WPARAM(0), LPARAM(0)) };
    }
}

/// Un `HICON` propio, que se destruye al soltarlo.
struct Icon(HICON);

impl Icon {
    /// El de `file` al tamaño que toca en la barra de tareas con la escala de ahora.
    fn small(file: &[u8]) -> Option<Self> {
        let (mut x, mut y) = (96, 96);
        // SAFETY: `x` e `y` viven durante la llamada.
        let pixels = unsafe {
            let primary = MonitorFromPoint(POINT::default(), MONITOR_DEFAULTTOPRIMARY);
            let _ = GetDpiForMonitor(primary, MDT_EFFECTIVE_DPI, &raw mut x, &raw mut y);
            GetSystemMetricsForDpi(SM_CXSMICON, x)
        };
        let entry = ico::best(file, u32::try_from(pixels).ok()?)?;
        // SAFETY: los bytes de una imagen de un `.ico`, con su longitud; Windows los copia.
        let icon = unsafe {
            CreateIconFromResourceEx(
                entry.data,
                true,
                0x0003_0000,
                pixels,
                pixels,
                LR_DEFAULTCOLOR,
            )
        };
        icon.ok().map(Self)
    }
}

impl Drop for Icon {
    fn drop(&mut self) {
        // SAFETY: lo creó `small` y nadie más lo destruye: el shell guarda una copia.
        let _ = unsafe { DestroyIcon(self.0) };
    }
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        ..Default::default()
    }
}

/// El texto del icono, cortado a lo que cabe sin partir un carácter.
fn tip(text: &str, into: &mut [u16]) {
    let room = into.len().saturating_sub(1);
    let mut used = 0;
    for c in text.chars() {
        let mut units = [0; 2];
        let units = c.encode_utf16(&mut units);
        if used + units.len() > room {
            break;
        }
        into[used..used + units.len()].copy_from_slice(units);
        used += units.len();
    }
    into[used..].fill(0);
}

/// Deja el icono como toca, con lo que sabe hacer el shell: cambiarlo o, si no está, ponerlo. `true` si está
/// puesto. No se recuerda si ya estaba: Windows reenvía `TaskbarCreated` también al cambiar la escala, con el
/// icono todavía puesto, y entonces añadirlo falla.
fn put(modify: impl FnOnce() -> bool, add: impl FnOnce() -> bool) -> bool {
    modify() || add()
}

/// Pone el icono con lo de ahora. Si no se puede (la barra de tareas todavía no está), lo vuelve a intentar.
fn refresh(hwnd: HWND, tray: &Tray) {
    let view: View = tray.app.view();
    let Some(icon) = Icon::small(view.icon) else {
        // SAFETY: un temporizador de nuestra ventana: se vuelve a intentar.
        unsafe { SetTimer(Some(hwnd), RETRY_TIMER, RETRY_MS, None) };
        return;
    };
    let mut data = icon_data(hwnd);
    data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    data.uCallbackMessage = ICON_EVENT;
    data.hIcon = icon.0;
    tip(&view.tooltip, &mut data.szTip);
    // El título de la ventana, que no se ve, dice lo mismo: así se puede comprobar desde fuera.
    // SAFETY: nuestra ventana y un texto terminado en cero.
    let _ = unsafe { SetWindowTextW(hwnd, &HSTRING::from(view.tooltip.as_str())) };
    let added = put(
        // SAFETY: `data` vive durante la llamada; el shell copia el icono.
        || unsafe { Shell_NotifyIconW(NIM_MODIFY, &raw const data) }.as_bool(),
        || {
            // SAFETY: como arriba; la versión se pide para el icono recién puesto.
            let added = unsafe { Shell_NotifyIconW(NIM_ADD, &raw const data) }.as_bool();
            if added {
                let mut versioned = data;
                versioned.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                let _ = unsafe { Shell_NotifyIconW(NIM_SETVERSION, &raw const versioned) };
            }
            added
        },
    );
    // SAFETY: un temporizador de nuestra ventana.
    unsafe {
        if added {
            let _ = KillTimer(Some(hwnd), RETRY_TIMER);
        } else {
            SetTimer(Some(hwnd), RETRY_TIMER, RETRY_MS, None);
        }
    }
}

fn open_menu(hwnd: HWND, tray: &Tray, anchor: POINT, keyboard: bool) {
    let view = tray.app.view();
    if matches!(menu::open(hwnd, anchor, view, keyboard), Ok(true)) {
        tray.keyboard.set(keyboard);
        tray.app.menu_opened();
    }
}

extern "system" fn proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let Some(tray) = current() else {
        // SAFETY: se le pasan los mismos argumentos que da Windows.
        return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
    };
    match message {
        ICON_EVENT => {
            // Versión 4: el suceso va en la parte baja de `lparam` y el punto, en `wparam`.
            let anchor = POINT {
                x: i32::from(wparam.0 as u16 as i16),
                y: i32::from((wparam.0 >> 16) as u16 as i16),
            };
            match lparam.0 as u32 & 0xFFFF {
                WM_LBUTTONDOWN | WM_RBUTTONDOWN => tray.mouse.set(true),
                WM_CONTEXTMENU => {
                    let keyboard = !tray.mouse.replace(false);
                    open_menu(hwnd, &tray, anchor, keyboard);
                }
                // Hasta que haya ventana (prompt 32), el clic abre el menú.
                NIN_SELECT => {
                    tray.mouse.set(false);
                    open_menu(hwnd, &tray, anchor, false);
                }
                NIN_KEYSELECT => open_menu(hwnd, &tray, anchor, true),
                _ => {}
            }
        }
        WAKE | WM_SETTINGCHANGE | WM_DISPLAYCHANGE | WM_DPICHANGED => refresh(hwnd, &tray),
        WM_TIMER if wparam.0 == RETRY_TIMER => refresh(hwnd, &tray),
        MENU_CLOSED => {
            tray.app.menu_closed();
            if tray.keyboard.replace(false) {
                let data = icon_data(hwnd);
                // SAFETY: `data` vive durante la llamada.
                let _ = unsafe { Shell_NotifyIconW(NIM_SETFOCUS, &raw const data) };
            }
            refresh(hwnd, &tray);
        }
        UNINSTALL_MESSAGE => {
            tray.app.uninstalling();
            // SAFETY: nuestra ventana.
            let _ = unsafe { DestroyWindow(hwnd) };
        }
        MENU_CHOSEN => {
            if tray.app.choose(wparam.0 as u32) == Flow::Exit {
                // SAFETY: nuestra ventana.
                let _ = unsafe { DestroyWindow(hwnd) };
            }
        }
        WM_DESTROY => {
            let data = icon_data(hwnd);
            // SAFETY: `data` vive durante la llamada.
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &raw const data);
                PostQuitMessage(0);
            }
        }
        // El Explorador se ha reiniciado: la barra es nueva y no tiene nuestro icono.
        m if m == tray.taskbar_created && m != 0 => refresh(hwnd, &tray),
        // SAFETY: como arriba.
        _ => return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
    LRESULT(0)
}

/// Pone el icono y atiende la bandeja en este hilo hasta que se elija salir o se cierre su ventana. `started`
/// recibe con qué despertarla desde otros hilos.
pub fn run(app: Box<dyn App>, started: impl FnOnce(Waker)) -> std::io::Result<()> {
    // SAFETY: sin punteros. UI Automation necesita COM en este hilo.
    let _ = unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        CoInitializeEx(None, COINIT_APARTMENTTHREADED)
    };
    // SAFETY: textos fijos, una estructura que vive durante la llamada y una función de ventana con la
    // firma que pide `WNDPROC`.
    let (hwnd, taskbar_created) = unsafe {
        let instance = GetModuleHandleW(None)?;
        let taskbar_created = RegisterWindowMessageW(w!("TaskbarCreated"));
        let class_name = HSTRING::from(TRAY_CLASS);
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(proc),
            hInstance: instance.into(),
            lpszClassName: windows::core::PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        if RegisterClassExW(&raw const class) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Oculta pero de nivel superior: una ventana solo de mensajes no recibe `TaskbarCreated`.
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            &class_name,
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
        )?;
        // Si la interfaz se ejecutara elevada, Windows no le dejaría llegar el aviso del Explorador.
        let _ = ChangeWindowMessageFilterEx(hwnd, taskbar_created, MSGFLT_ALLOW, None);
        (hwnd, taskbar_created)
    };
    let tray = Rc::new(Tray {
        app: Rc::from(app),
        taskbar_created,
        mouse: Cell::new(false),
        keyboard: Cell::new(false),
    });
    TRAY.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&tray)));
    refresh(hwnd, &tray);
    drop(tray);
    started(Waker(hwnd.0 as isize));
    let mut message = MSG::default();
    // SAFETY: `message` vive durante cada llamada.
    unsafe {
        while GetMessageW(&raw mut message, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&raw const message);
            DispatchMessageW(&raw const message);
        }
    }
    TRAY.with(|slot| slot.borrow_mut().take());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lo que hace el shell: solo cambia un icono que está, y solo pone uno que no está.
    fn shell(there: bool) -> (bool, &'static str) {
        let did = std::cell::Cell::new("nada");
        let note = |what: &'static str, works: bool| {
            if works {
                did.set(what);
            }
            works
        };
        let is = put(|| note("cambia", there), || note("pone", !there));
        (is, did.get())
    }

    #[test]
    fn el_icono_se_cambia_si_esta_y_se_pone_si_no() {
        // Al arrancar, o tras reiniciarse el Explorador: no está.
        assert_eq!(shell(false), (true, "pone"));
        // Ya está: también cuando Windows reenvía `TaskbarCreated` al cambiar la escala.
        assert_eq!(shell(true), (true, "cambia"));
        assert!(!put(|| false, || false), "no hay barra de tareas");
    }

    #[test]
    fn el_texto_del_icono_se_corta_sin_partir_un_caracter() {
        let mut into = [7u16; 8];
        tip("abc", &mut into);
        assert_eq!(into, [97, 98, 99, 0, 0, 0, 0, 0]);
        tip("abcdef😀g", &mut into);
        // El emoji son dos unidades y no caben con el cero.
        assert_eq!(into, [97, 98, 99, 100, 101, 102, 0, 0]);
        tip("abcdefghij", &mut into);
        assert_eq!(into[7], 0);
    }
}
