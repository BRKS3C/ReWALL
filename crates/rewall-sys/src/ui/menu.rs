//! El menú propio (D23): una ventana emergente con acrílico, esquinas redondeadas e iconos, con las medidas
//! de los menús de WinUI. Se maneja con ratón, teclado y lector de pantalla ([`super::accessible`]). En
//! Windows 10 el fondo es liso.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWMSBT_TRANSIENTWINDOW, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DWMWINDOWATTRIBUTE, DwmExtendFrameIntoClientArea,
    DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, GetMonitorInfoW, InvalidateRect, MONITOR_DEFAULTTONEAREST, MONITORINFO,
    MonitorFromPoint, PAINTSTRUCT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{MARGINS, WM_MOUSELEAVE};
use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_RETURN,
    VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CS_DROPSHADOW, CreateWindowExW, DefWindowProcW, DestroyWindow, IDC_ARROW, LoadCursorW,
    PostMessageW, RegisterClassExW, SW_SHOW, SetForegroundWindow, ShowWindow, WA_INACTIVE,
    WM_ACTIVATE, WM_APP, WM_CHAR, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_GETOBJECT, WM_KEYDOWN,
    WM_LBUTTONUP, WM_MOUSEMOVE, WM_PAINT, WM_RBUTTONUP, WNDCLASSEXW, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};
use windows::core::w;

use super::accessible::{self, Element, Shared};
use super::canvas::{Align, Canvas, Color, Font};
use super::theme::{Families, Palette, screen_reader};
use super::{Row, View};

const WIDTH: f32 = 288.0;
const HEADER: f32 = 60.0;
const ROW: f32 = 36.0;
const SEPARATOR: f32 = 9.0;
const MARGIN: f32 = 4.0;
/// El icono de la cabecera: 32, 48 y 64 px al 100, 150 y 200 %, todos en el `.ico`.
const LOGO: f32 = 32.0;

/// Mensajes que se manda el menú a sí mismo desde UI Automation.
pub(super) const MENU_INVOKE: u32 = WM_APP + 20;
pub(super) const MENU_FOCUS: u32 = WM_APP + 21;
/// Mensajes al dueño del menú.
pub(super) const MENU_CHOSEN: u32 = WM_APP + 30;
pub(super) const MENU_CLOSED: u32 = WM_APP + 31;

/// Dónde va cada fila: índice, parte de arriba y alto, en píxeles lógicos; y el alto de todo.
fn layout(view: &View) -> (Vec<(usize, f32, f32)>, f32) {
    let mut y = HEADER + SEPARATOR;
    let rows = view
        .menu
        .rows
        .iter()
        .enumerate()
        .map(|(index, row)| {
            let height = match row {
                Row::Item { .. } => ROW,
                Row::Separator => SEPARATOR,
            };
            y += height;
            (index, y - height, height)
        })
        .collect();
    (rows, y + MARGIN)
}

fn size(view: &View, scale: f32) -> (i32, i32) {
    (
        (WIDTH * scale).round() as i32,
        (layout(view).1 * scale).round() as i32,
    )
}

/// Lo que se ve, y lo que se puede leer: el estado y cada orden.
fn elements(view: &View) -> Vec<Element> {
    let mut elements = vec![Element {
        name: view.menu.status.clone(),
        enabled: true,
        row: None,
        top: 0.0,
        height: HEADER,
    }];
    let (rows, _) = layout(view);
    elements.extend(rows.into_iter().filter_map(|(index, top, height)| {
        match &view.menu.rows[index] {
            Row::Item { label, enabled, .. } => Some(Element {
                name: label.clone(),
                enabled: *enabled,
                row: Some(index),
                top,
                height,
            }),
            Row::Separator => None,
        }
    }));
    elements
}

struct Look {
    palette: Palette,
    families: Families,
    acrylic: bool,
    scale: f32,
}

fn paint(view: &View, look: &Look, marked_row: Option<usize>) -> Option<Canvas> {
    let e = look.scale;
    let (width, height) = size(view, e);
    let mut canvas = Canvas::new(width, height)?;
    let palette = &look.palette;
    let alpha = if look.acrylic {
        palette.background_alpha
    } else {
        255
    };
    canvas.fill(palette.background.with_alpha(alpha));
    let area = |x: f32, y: f32, w: f32, h: f32| RECT {
        left: (x * e).round() as i32,
        top: (y * e).round() as i32,
        right: ((x + w) * e).round() as i32,
        bottom: ((y + h) * e).round() as i32,
    };
    let families = &look.families;
    let normal = Font::new(families.text, 14.0 * e, 400);
    let small = Font::new(families.small, 12.0 * e, 400);
    let strong = Font::new(families.strong, 14.0 * e, 600);
    let icons = Font::new(families.icons, 16.0 * e, 400);

    let logo = (LOGO * e).round() as u32;
    canvas.icon(
        view.icon,
        logo,
        (12.0 * e).round() as i32,
        ((HEADER - LOGO) / 2.0 * e).round() as i32,
    );
    canvas.text(
        &view.menu.title,
        &strong,
        area(56.0, 11.0, WIDTH - 68.0, 20.0),
        Align::Left,
        palette.text,
    );
    canvas.text(
        &view.menu.status,
        &small,
        area(56.0, 31.0, WIDTH - 68.0, 17.0),
        Align::Left,
        palette.text_2,
    );
    let line = |canvas: &mut Canvas, y: f32| {
        let thickness = e.floor().max(1.0);
        canvas.rounded(
            0.0,
            (y * e).round(),
            WIDTH * e,
            thickness,
            0.0,
            palette.line,
        );
    };
    line(&mut canvas, HEADER);
    let (rows, _) = layout(view);
    for (index, y, h) in rows {
        let Row::Item {
            glyph,
            label,
            enabled,
            ..
        } = &view.menu.rows[index]
        else {
            line(&mut canvas, y + 4.0);
            continue;
        };
        let marked = marked_row == Some(index);
        if marked {
            canvas.rounded(
                MARGIN * e,
                (y + 1.0) * e,
                (WIDTH - 2.0 * MARGIN) * e,
                (h - 2.0) * e,
                4.0 * e,
                palette.hover,
            );
        }
        let color: Color = match (enabled, marked) {
            (false, _) => palette.disabled,
            (true, true) => palette.hover_text,
            (true, false) => palette.text,
        };
        let glyph = glyph.to_string();
        canvas.text(&glyph, &icons, area(16.0, y, 24.0, h), Align::Center, color);
        canvas.text(
            label,
            &normal,
            area(56.0, y - 1.0, WIDTH - 68.0, h),
            Align::Left,
            color,
        );
    }
    Some(canvas)
}

/// Una imagen del menú, sin ventana: para mirarlo en cada escala y tema.
pub struct Picture {
    pub width: i32,
    pub height: i32,
    /// BGRA, de arriba abajo.
    pub pixels: Vec<u32>,
}

/// El menú pintado sin acrílico, con la fila `marked` señalada.
pub fn picture(view: &View, scale: f32, dark: bool, marked: Option<usize>) -> Option<Picture> {
    let look = Look {
        palette: Palette::of(dark),
        families: Families::current(),
        acrylic: false,
        scale,
    };
    let canvas = paint(view, &look, marked)?;
    Some(Picture {
        width: canvas.width,
        height: canvas.height,
        pixels: canvas.pixels().to_vec(),
    })
}

struct Menu {
    view: View,
    look: Look,
    shared: Arc<Shared>,
    owner: HWND,
}

thread_local!(static MENU: RefCell<Option<Rc<Menu>>> = const { RefCell::new(None) });

fn current() -> Option<Rc<Menu>> {
    MENU.with(|menu| menu.borrow().clone())
}

fn repaint(hwnd: HWND) {
    // SAFETY: `hwnd` es la ventana del menú.
    let _ = unsafe { InvalidateRect(Some(hwnd), None, false) };
}

/// Señala el elemento `target` (o ninguno) y, si cambia, lo pinta y lo anuncia.
fn mark(hwnd: HWND, menu: &Menu, target: Option<usize>) {
    if menu.shared.set_marked(target) {
        repaint(hwnd);
        if let Some(index) = target {
            accessible::focused(&menu.shared, index);
        }
    }
}

/// Las órdenes que se pueden señalar.
fn choosable(menu: &Menu) -> Vec<usize> {
    menu.shared
        .elements
        .iter()
        .enumerate()
        .filter(|(_, element)| element.row.is_some() && element.enabled)
        .map(|(index, _)| index)
        .collect()
}

fn step(hwnd: HWND, menu: &Menu, forward: bool) {
    let items = choosable(menu);
    let now = menu.shared.marked();
    let next = match now.and_then(|now| items.iter().position(|&i| i == now)) {
        Some(at) if forward => items.get((at + 1) % items.len()),
        Some(at) => items.get((at + items.len() - 1) % items.len()),
        None if forward => items.first(),
        None => items.last(),
    };
    mark(hwnd, menu, next.copied());
}

/// Cierra el menú y le pide al dueño que cumpla la orden `index`.
fn activate(hwnd: HWND, menu: &Menu, index: usize) {
    let Some(element) = menu.shared.elements.get(index) else {
        return;
    };
    let Some(Row::Item {
        id, enabled: true, ..
    }) = element.row.and_then(|row| menu.view.menu.rows.get(row))
    else {
        return;
    };
    let (id, owner) = (*id, menu.owner);
    // SAFETY: nuestras dos ventanas; el mensaje no lleva punteros.
    unsafe {
        let _ = DestroyWindow(hwnd);
        let _ = PostMessageW(Some(owner), MENU_CHOSEN, WPARAM(id as usize), LPARAM(0));
    }
}

/// El elemento bajo el punto `y` de la ventana.
fn at(menu: &Menu, y: f32) -> Option<usize> {
    let e = menu.look.scale;
    menu.shared.elements.iter().position(|element| {
        element.row.is_some()
            && element.enabled
            && y >= element.top * e
            && y < (element.top + element.height) * e
    })
}

fn key(hwnd: HWND, menu: &Menu, code: u16) {
    let is = |key: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY| code == key.0;
    if is(VK_ESCAPE) {
        // SAFETY: nuestra ventana.
        let _ = unsafe { DestroyWindow(hwnd) };
    } else if is(VK_DOWN) || is(VK_TAB) {
        step(hwnd, menu, true);
    } else if is(VK_UP) {
        step(hwnd, menu, false);
    } else if is(VK_HOME) {
        mark(hwnd, menu, choosable(menu).first().copied());
    } else if is(VK_END) {
        mark(hwnd, menu, choosable(menu).last().copied());
    } else if (is(VK_RETURN) || is(VK_SPACE))
        && let Some(marked) = menu.shared.marked()
    {
        activate(hwnd, menu, marked);
    }
}

/// La inicial de una orden la elige, como en los menús de Windows.
fn letter(hwnd: HWND, menu: &Menu, typed: char) {
    let typed = typed.to_lowercase().next();
    let found = choosable(menu).into_iter().find(|&index| {
        menu.shared.elements[index]
            .name
            .chars()
            .next()
            .and_then(|first| first.to_lowercase().next())
            == typed
    });
    if let Some(index) = found {
        activate(hwnd, menu, index);
    }
}

extern "system" fn proc(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let Some(menu) = current() else {
        // SAFETY: se le pasan los mismos argumentos que da Windows.
        return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
    };
    let low_y = || f32::from((lparam.0 >> 16) as u16 as i16);
    match message {
        WM_ERASEBKGND => return LRESULT(1),
        WM_PAINT => {
            let marked = menu
                .shared
                .marked()
                .and_then(|index| menu.shared.elements.get(index)?.row);
            let canvas = paint(&menu.view, &menu.look, marked);
            let mut ps = PAINTSTRUCT::default();
            // SAFETY: `ps` vive durante las dos llamadas, sobre nuestra ventana.
            unsafe {
                let dc = BeginPaint(hwnd, &raw mut ps);
                if let Some(canvas) = &canvas {
                    canvas.copy_to(dc);
                }
                let _ = EndPaint(hwnd, &raw const ps);
            }
        }
        WM_MOUSEMOVE => {
            mark(hwnd, &menu, at(&menu, low_y()));
            let mut track = TRACKMOUSEEVENT {
                cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: hwnd,
                dwHoverTime: 0,
            };
            // SAFETY: `track` dice su tamaño y vive durante la llamada.
            let _ = unsafe { TrackMouseEvent(&raw mut track) };
        }
        WM_MOUSELEAVE => mark(hwnd, &menu, None),
        WM_LBUTTONUP | WM_RBUTTONUP => {
            if let Some(index) = at(&menu, low_y()) {
                activate(hwnd, &menu, index);
            }
        }
        WM_KEYDOWN => key(hwnd, &menu, wparam.0 as u16),
        WM_CHAR => {
            if let Some(typed) = char::from_u32(wparam.0 as u32).filter(|c| c.is_alphabetic()) {
                letter(hwnd, &menu, typed);
            }
        }
        // Clic fuera u otra ventana delante.
        WM_ACTIVATE if wparam.0 as u32 & 0xFFFF == WA_INACTIVE => {
            // SAFETY: nuestra ventana.
            let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
        }
        WM_GETOBJECT => {
            if let Some(result) = accessible::object(hwnd, wparam, lparam, &menu.shared) {
                return result;
            }
            // SAFETY: como arriba.
            return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) };
        }
        MENU_INVOKE => activate(hwnd, &menu, wparam.0),
        MENU_FOCUS => mark(hwnd, &menu, Some(wparam.0)),
        WM_DESTROY => {
            accessible::disconnect(hwnd);
            let owner = menu.owner;
            drop(menu);
            MENU.with(|menu| menu.borrow_mut().take());
            // SAFETY: la ventana dueña es nuestra; el mensaje no lleva punteros.
            let _ = unsafe { PostMessageW(Some(owner), MENU_CLOSED, WPARAM(0), LPARAM(0)) };
        }
        // SAFETY: como arriba.
        _ => return unsafe { DefWindowProcW(hwnd, message, wparam, lparam) },
    }
    LRESULT(0)
}

fn dpi_at(point: POINT) -> u32 {
    let (mut x, mut y) = (96, 96);
    // SAFETY: `x` e `y` viven durante la llamada.
    unsafe {
        let monitor = MonitorFromPoint(point, MONITOR_DEFAULTTONEAREST);
        let _ = GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &raw mut x, &raw mut y);
    }
    x
}

fn attribute(hwnd: HWND, which: DWMWINDOWATTRIBUTE, value: i32) -> bool {
    // SAFETY: `value` mide 4 bytes, los que se dicen, y DWM los copia.
    unsafe { DwmSetWindowAttribute(hwnd, which, (&raw const value).cast(), 4) }.is_ok()
}

/// Abre el menú de `view` con su esquina de abajo a la derecha en `anchor`, sin salirse del área de trabajo.
/// Si ya está abierto, no hace nada. `keyboard`: se ha pedido sin ratón, y empieza señalada la primera orden.
pub(super) fn open(
    owner: HWND,
    anchor: POINT,
    view: View,
    keyboard: bool,
) -> windows::core::Result<bool> {
    if current().is_some() {
        return Ok(false);
    }
    let scale = dpi_at(anchor) as f32 / 96.0;
    let (width, height) = size(&view, scale);
    let (palette, translucent) = Palette::current();
    // SAFETY: punteros a variables locales de los tamaños que se declaran; los textos son fijos y la
    // función de ventana tiene la firma que pide `WNDPROC`.
    let hwnd = unsafe {
        let mut monitor = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let _ = GetMonitorInfoW(
            MonitorFromPoint(anchor, MONITOR_DEFAULTTONEAREST),
            &raw mut monitor,
        );
        let edge = (8.0 * scale) as i32;
        let work = monitor.rcWork;
        let x = (anchor.x - width)
            .min(work.right - width - edge)
            .max(work.left + edge);
        let y = (anchor.y - height)
            .min(work.bottom - height - edge)
            .max(work.top + edge);
        let instance = GetModuleHandleW(None)?;
        let class = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_DROPSHADOW,
            lpfnWndProc: Some(proc),
            hInstance: instance.into(),
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            lpszClassName: w!("ReWALL.Menu"),
            ..Default::default()
        };
        // La segunda vez ya existe: no importa.
        RegisterClassExW(&raw const class);
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            class.lpszClassName,
            w!("ReWALL"),
            WS_POPUP,
            x,
            y,
            width,
            height,
            Some(owner),
            None,
            Some(instance.into()),
            None,
        )?
    };
    let _ = attribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, i32::from(palette.dark));
    let _ = attribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND.0);
    let whole = MARGINS {
        cxLeftWidth: -1,
        cxRightWidth: -1,
        cyTopHeight: -1,
        cyBottomHeight: -1,
    };
    // En Windows 10 no hay acrílico: `DwmSetWindowAttribute` falla y el fondo es liso.
    let acrylic = translucent
        && attribute(hwnd, DWMWA_SYSTEMBACKDROP_TYPE, DWMSBT_TRANSIENTWINDOW.0)
        // SAFETY: `whole` vive durante la llamada.
        && unsafe { DwmExtendFrameIntoClientArea(hwnd, &raw const whole) }.is_ok();
    let shared = Arc::new(Shared::new(
        hwnd,
        view.menu.title.clone(),
        elements(&view),
        scale,
    ));
    let menu = Rc::new(Menu {
        view,
        look: Look {
            palette,
            families: Families::current(),
            acrylic,
            scale,
        },
        shared,
        owner,
    });
    MENU.with(|slot| *slot.borrow_mut() = Some(Rc::clone(&menu)));
    // SAFETY: nuestra ventana, recién creada.
    unsafe {
        let _ = SetForegroundWindow(hwnd);
        let _ = ShowWindow(hwnd, SW_SHOW);
    }
    accessible::opened(&menu.shared);
    if keyboard || screen_reader() {
        step(hwnd, &menu, true);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Menu as Content;

    fn view() -> View {
        View {
            icon: include_bytes!("../../../../assets/logo/bandeja-activo.ico"),
            tooltip: "ReWALL".to_owned(),
            menu: Content {
                title: "ReWALL".to_owned(),
                status: "Funcionando".to_owned(),
                rows: vec![
                    Row::Item {
                        id: 1,
                        glyph: 'a',
                        label: "Abrir".to_owned(),
                        enabled: false,
                    },
                    Row::Separator,
                    Row::Item {
                        id: 2,
                        glyph: 'b',
                        label: "Salir".to_owned(),
                        enabled: true,
                    },
                ],
            },
        }
    }

    #[test]
    fn el_estado_y_las_ordenes_se_pueden_leer_y_los_separadores_no() {
        let elements = elements(&view());
        let read: Vec<(&str, bool, Option<usize>)> = elements
            .iter()
            .map(|e| (e.name.as_str(), e.enabled, e.row))
            .collect();
        assert_eq!(
            read,
            [
                ("Funcionando", true, None),
                ("Abrir", false, Some(0)),
                ("Salir", true, Some(2)),
            ]
        );
        // Sin solaparse y dentro del menú.
        let height = layout(&view()).1;
        for pair in elements.windows(2) {
            assert!(pair[0].top + pair[0].height <= pair[1].top);
        }
        assert!(elements.iter().all(|e| e.top + e.height <= height));
    }

    #[test]
    fn se_pinta_en_cada_escala_y_tema() {
        for scale in [1.0, 1.5, 2.0] {
            for dark in [false, true] {
                let picture = picture(&view(), scale, dark, Some(2)).unwrap();
                assert_eq!(picture.width, (WIDTH * scale) as i32);
                assert_eq!(
                    picture.pixels.len(),
                    (picture.width * picture.height) as usize
                );
                // Sin acrílico, todo opaco.
                assert!(picture.pixels.iter().all(|p| p >> 24 == 255));
                let first = picture.pixels[0];
                assert!(picture.pixels.iter().any(|&p| p != first), "en blanco");
            }
        }
    }
}
