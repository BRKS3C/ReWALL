//! El menú propio para los lectores de pantalla (UI Automation): un menú con la línea de estado y sus
//! órdenes. Sin esto, una ventana dibujada a mano no existe para ellos.

// Las constantes de Windows no van en mayúsculas.
#![allow(non_upper_case_globals)]

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::System::Com::SAFEARRAY;
use windows::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayDestroy, SafeArrayPutElement};
use windows::Win32::System::Variant::{VARIANT, VT_I4};
use windows::Win32::UI::Accessibility::{
    IInvokeProvider, IInvokeProvider_Impl, IRawElementProviderFragment,
    IRawElementProviderFragment_Impl, IRawElementProviderFragmentRoot,
    IRawElementProviderFragmentRoot_Impl, IRawElementProviderSimple,
    IRawElementProviderSimple_Impl, NavigateDirection, NavigateDirection_FirstChild,
    NavigateDirection_LastChild, NavigateDirection_NextSibling, NavigateDirection_Parent,
    NavigateDirection_PreviousSibling, NotifyWinEvent, ProviderOptions,
    ProviderOptions_ServerSideProvider, ProviderOptions_UseComThreading,
    UIA_AutomationFocusChangedEventId, UIA_AutomationIdPropertyId, UIA_ControlTypePropertyId,
    UIA_E_ELEMENTNOTENABLED, UIA_HasKeyboardFocusPropertyId, UIA_InvokePatternId,
    UIA_IsContentElementPropertyId, UIA_IsControlElementPropertyId, UIA_IsEnabledPropertyId,
    UIA_IsKeyboardFocusablePropertyId, UIA_MenuControlTypeId, UIA_MenuItemControlTypeId,
    UIA_MenuOpenedEventId, UIA_NamePropertyId, UIA_PATTERN_ID, UIA_PROPERTY_ID,
    UIA_TextControlTypeId, UiaAppendRuntimeId, UiaDisconnectAllProviders, UiaHostProviderFromHwnd,
    UiaRaiseAutomationEvent, UiaRect, UiaReturnRawElementProvider, UiaRootObjectId,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EVENT_SYSTEM_MENUPOPUPSTART, GetWindowRect, OBJID_CLIENT, PostMessageW,
};
use windows::core::{Error, HRESULT, IUnknown, IUnknownImpl as _, Result, implement};

use super::menu::{MENU_FOCUS, MENU_INVOKE};

/// Algo que se puede leer: la línea de estado o una orden.
#[derive(Debug, Clone)]
pub(super) struct Element {
    pub name: String,
    pub enabled: bool,
    /// La fila del menú. `None`: la línea de estado.
    pub row: Option<usize>,
    /// Dónde está, en píxeles lógicos dentro del menú.
    pub top: f32,
    pub height: f32,
}

/// Lo que comparten el menú y sus proveedores.
pub(super) struct Shared {
    hwnd: isize,
    title: String,
    pub elements: Vec<Element>,
    scale: f32,
    marked: Mutex<Option<usize>>,
}

impl Shared {
    pub fn new(hwnd: HWND, title: String, elements: Vec<Element>, scale: f32) -> Self {
        Self {
            hwnd: hwnd.0 as isize,
            title,
            elements,
            scale,
            marked: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<usize>> {
        self.marked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn marked(&self) -> Option<usize> {
        *self.lock()
    }

    /// `true` si cambia.
    pub fn set_marked(&self, target: Option<usize>) -> bool {
        std::mem::replace(&mut *self.lock(), target) != target
    }

    fn window(&self) -> HWND {
        HWND(self.hwnd as *mut core::ffi::c_void)
    }

    fn screen(&self) -> RECT {
        let mut rect = RECT::default();
        // SAFETY: `rect` es una salida válida; con una ventana que ya no existe solo falla.
        let _ = unsafe { GetWindowRect(self.window(), &mut rect) };
        rect
    }

    fn bounds(&self, top: f32, height: f32) -> UiaRect {
        let window = self.screen();
        UiaRect {
            left: f64::from(window.left),
            top: f64::from(window.top) + f64::from(top * self.scale),
            width: f64::from(window.right - window.left),
            height: f64::from(height * self.scale),
        }
    }

    fn post(&self, message: u32, index: usize) -> Result<()> {
        // SAFETY: un mensaje sin punteros a la ventana del menú.
        unsafe { PostMessageW(Some(self.window()), message, WPARAM(index), LPARAM(0)) }
    }
}

#[implement(
    IRawElementProviderSimple,
    IRawElementProviderFragment,
    IRawElementProviderFragmentRoot
)]
struct Root(Arc<Shared>);

#[implement(
    IRawElementProviderSimple,
    IRawElementProviderFragment,
    IInvokeProvider
)]
struct Child(Arc<Shared>, usize);

fn root(shared: &Arc<Shared>) -> IRawElementProviderSimple {
    Root(Arc::clone(shared)).into()
}

fn child(shared: &Arc<Shared>, index: usize) -> Option<IRawElementProviderSimple> {
    (index < shared.elements.len()).then(|| Child(Arc::clone(shared), index).into())
}

fn fragment(shared: &Arc<Shared>, index: usize) -> Result<IRawElementProviderFragment> {
    if index >= shared.elements.len() {
        return Err(Error::empty());
    }
    Ok(Child(Arc::clone(shared), index).into())
}

/// Lo que contesta la ventana a `WM_GETOBJECT`, si la pregunta es de UI Automation.
pub(super) fn object(
    hwnd: HWND,
    wparam: WPARAM,
    lparam: LPARAM,
    shared: &Arc<Shared>,
) -> Option<LRESULT> {
    // Solo cuentan los 32 bits de abajo.
    if lparam.0 as i32 != UiaRootObjectId {
        return None;
    }
    // SAFETY: nuestra ventana y sus propios argumentos; UI Automation guarda su referencia al proveedor.
    Some(unsafe { UiaReturnRawElementProvider(hwnd, wparam, lparam, &root(shared)) })
}

/// Avisa a los lectores de que se ha abierto un menú.
pub(super) fn opened(shared: &Arc<Shared>) {
    // SAFETY: un aviso sin punteros sobre nuestra ventana.
    unsafe {
        NotifyWinEvent(
            EVENT_SYSTEM_MENUPOPUPSTART,
            shared.window(),
            OBJID_CLIENT.0,
            0,
        );
    }
    // SAFETY: el proveedor vive durante la llamada. Sin nadie escuchando no hace nada.
    let _ = unsafe { UiaRaiseAutomationEvent(&root(shared), UIA_MenuOpenedEventId) };
}

/// Avisa de que el foco está en `index`.
pub(super) fn focused(shared: &Arc<Shared>, index: usize) {
    if let Some(element) = child(shared, index) {
        // SAFETY: como en `opened`.
        let _ = unsafe { UiaRaiseAutomationEvent(&element, UIA_AutomationFocusChangedEventId) };
    }
}

/// La ventana se cierra: que UI Automation suelte sus proveedores.
pub(super) fn disconnect(hwnd: HWND) {
    // SAFETY: nuestra ventana, que se está destruyendo; sin proveedor, solo suelta los que hubiera.
    unsafe {
        UiaReturnRawElementProvider(
            hwnd,
            WPARAM(0),
            LPARAM(0),
            None::<&IRawElementProviderSimple>,
        );
        let _ = UiaDisconnectAllProviders();
    }
}

fn options() -> ProviderOptions {
    // En el hilo de la ventana, que es donde están sus datos.
    ProviderOptions(ProviderOptions_ServerSideProvider.0 | ProviderOptions_UseComThreading.0)
}

impl IRawElementProviderSimple_Impl for Root_Impl {
    fn ProviderOptions(&self) -> Result<ProviderOptions> {
        Ok(options())
    }

    fn GetPatternProvider(&self, _: UIA_PATTERN_ID) -> Result<IUnknown> {
        Err(Error::empty())
    }

    fn GetPropertyValue(&self, property: UIA_PROPERTY_ID) -> Result<VARIANT> {
        Ok(match property {
            UIA_NamePropertyId => VARIANT::from(self.0.title.as_str()),
            UIA_ControlTypePropertyId => VARIANT::from(UIA_MenuControlTypeId.0),
            UIA_AutomationIdPropertyId => VARIANT::from("rewall.menu"),
            UIA_IsControlElementPropertyId
            | UIA_IsContentElementPropertyId
            | UIA_IsEnabledPropertyId
            | UIA_IsKeyboardFocusablePropertyId => VARIANT::from(true),
            _ => VARIANT::default(),
        })
    }

    fn HostRawElementProvider(&self) -> Result<IRawElementProviderSimple> {
        // SAFETY: nuestra ventana.
        unsafe { UiaHostProviderFromHwnd(self.0.window()) }
    }
}

impl IRawElementProviderFragment_Impl for Root_Impl {
    fn Navigate(&self, direction: NavigateDirection) -> Result<IRawElementProviderFragment> {
        match direction {
            NavigateDirection_FirstChild => fragment(&self.0, 0),
            NavigateDirection_LastChild => fragment(&self.0, self.0.elements.len().wrapping_sub(1)),
            _ => Err(Error::empty()),
        }
    }

    fn GetRuntimeId(&self) -> Result<*mut SAFEARRAY> {
        // La de la ventana ya la identifica.
        Ok(std::ptr::null_mut())
    }

    fn BoundingRectangle(&self) -> Result<UiaRect> {
        // La pone la ventana.
        Ok(UiaRect::default())
    }

    fn GetEmbeddedFragmentRoots(&self) -> Result<*mut SAFEARRAY> {
        Ok(std::ptr::null_mut())
    }

    fn SetFocus(&self) -> Result<()> {
        Ok(())
    }

    fn FragmentRoot(&self) -> Result<IRawElementProviderFragmentRoot> {
        Ok(Root(Arc::clone(&self.0)).into())
    }
}

impl IRawElementProviderFragmentRoot_Impl for Root_Impl {
    fn ElementProviderFromPoint(&self, x: f64, y: f64) -> Result<IRawElementProviderFragment> {
        let window = self.0.screen();
        let point = POINT {
            x: x as i32,
            y: y as i32,
        };
        let inside = point.x >= window.left && point.x < window.right;
        let found = self.0.elements.iter().position(|element| {
            let bounds = self.0.bounds(element.top, element.height);
            inside && y >= bounds.top && y < bounds.top + bounds.height
        });
        match found {
            Some(index) => fragment(&self.0, index),
            None => Err(Error::empty()),
        }
    }

    fn GetFocus(&self) -> Result<IRawElementProviderFragment> {
        match self.0.marked() {
            Some(index) => fragment(&self.0, index),
            None => Err(Error::empty()),
        }
    }
}

impl Child_Impl {
    fn element(&self) -> Result<&Element> {
        self.0.elements.get(self.1).ok_or_else(Error::empty)
    }
}

impl IRawElementProviderSimple_Impl for Child_Impl {
    fn ProviderOptions(&self) -> Result<ProviderOptions> {
        Ok(options())
    }

    fn GetPatternProvider(&self, pattern: UIA_PATTERN_ID) -> Result<IUnknown> {
        if pattern == UIA_InvokePatternId && self.element()?.row.is_some() {
            let invoke: IInvokeProvider = self.to_interface();
            return Ok(invoke.into());
        }
        Err(Error::empty())
    }

    fn GetPropertyValue(&self, property: UIA_PROPERTY_ID) -> Result<VARIANT> {
        let element = self.element()?;
        let item = element.row.is_some();
        Ok(match property {
            UIA_NamePropertyId => VARIANT::from(element.name.as_str()),
            UIA_ControlTypePropertyId => VARIANT::from(if item {
                UIA_MenuItemControlTypeId.0
            } else {
                UIA_TextControlTypeId.0
            }),
            UIA_AutomationIdPropertyId => VARIANT::from(format!("rewall.{}", self.1).as_str()),
            UIA_IsEnabledPropertyId => VARIANT::from(element.enabled),
            UIA_IsKeyboardFocusablePropertyId => VARIANT::from(item && element.enabled),
            UIA_HasKeyboardFocusPropertyId => VARIANT::from(self.0.marked() == Some(self.1)),
            UIA_IsControlElementPropertyId | UIA_IsContentElementPropertyId => VARIANT::from(true),
            _ => VARIANT::default(),
        })
    }

    fn HostRawElementProvider(&self) -> Result<IRawElementProviderSimple> {
        Err(Error::empty())
    }
}

/// El identificador que pide UI Automation a un fragmento: el de la ventana y un número propio.
fn runtime_id(number: i32) -> Result<*mut SAFEARRAY> {
    let values = [UiaAppendRuntimeId as i32, number];
    // SAFETY: crea un vector de dos enteros; lo destruye UI Automation, o aquí si no se puede llenar.
    let array = unsafe { SafeArrayCreateVector(VT_I4, 0, 2) };
    if array.is_null() {
        return Err(Error::empty());
    }
    for (index, value) in (0i32..).zip(values.iter()) {
        // SAFETY: `index` está dentro del vector y `value` es un entero del tipo del vector, que se copia.
        let put = unsafe { SafeArrayPutElement(array, &index, (value as *const i32).cast()) };
        if let Err(error) = put {
            // SAFETY: el vector es nuestro todavía.
            let _ = unsafe { SafeArrayDestroy(array) };
            return Err(error);
        }
    }
    Ok(array)
}

impl IRawElementProviderFragment_Impl for Child_Impl {
    fn Navigate(&self, direction: NavigateDirection) -> Result<IRawElementProviderFragment> {
        match direction {
            NavigateDirection_Parent => Ok(Root(Arc::clone(&self.0)).into()),
            NavigateDirection_NextSibling => fragment(&self.0, self.1.wrapping_add(1)),
            NavigateDirection_PreviousSibling => fragment(&self.0, self.1.wrapping_sub(1)),
            _ => Err(Error::empty()),
        }
    }

    fn GetRuntimeId(&self) -> Result<*mut SAFEARRAY> {
        runtime_id(i32::try_from(self.1).unwrap_or(i32::MAX))
    }

    fn BoundingRectangle(&self) -> Result<UiaRect> {
        let element = self.element()?;
        Ok(self.0.bounds(element.top, element.height))
    }

    fn GetEmbeddedFragmentRoots(&self) -> Result<*mut SAFEARRAY> {
        Ok(std::ptr::null_mut())
    }

    fn SetFocus(&self) -> Result<()> {
        let element = self.element()?;
        if element.row.is_some() && element.enabled {
            self.0.post(MENU_FOCUS, self.1)?;
        }
        Ok(())
    }

    fn FragmentRoot(&self) -> Result<IRawElementProviderFragmentRoot> {
        Ok(Root(Arc::clone(&self.0)).into())
    }
}

impl IInvokeProvider_Impl for Child_Impl {
    fn Invoke(&self) -> Result<()> {
        if !self.element()?.enabled {
            return Err(HRESULT(UIA_E_ELEMENTNOTENABLED as i32).into());
        }
        // Sin esperar: la orden puede cerrar el menú.
        self.0.post(MENU_INVOKE, self.1)
    }
}
