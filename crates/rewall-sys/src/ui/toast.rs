//! Los avisos de Windows (R14): el XML, enseñarlos, ponerlos al día y el activador COM que recibe los clics.
//!
//! Los textos pueden venir de cualquiera: van al XML **como nodos de texto y atributos del DOM**, nunca
//! juntando cadenas, así que no pueden meter elementos, imágenes ni enlaces. Los botones son siempre de
//! activación `foreground`, que llega al activador, nunca `protocol`.

use std::ffi::c_void;
use std::sync::Arc;

use windows::Data::Xml::Dom::{IXmlNode, XmlDocument};
use windows::UI::Notifications::{NotificationData, ToastNotification, ToastNotificationManager};
use windows::Win32::Foundation::{CLASS_E_NOAGGREGATION, E_POINTER};
use windows::Win32::System::Com::{
    CLSCTX_LOCAL_SERVER, CoIncrementMTAUsage, CoRegisterClassObject, CoRevokeClassObject,
    IClassFactory, IClassFactory_Impl, REGCLS_MULTIPLEUSE,
};
use windows::Win32::UI::Notifications::{
    INotificationActivationCallback, INotificationActivationCallback_Impl,
    NOTIFICATION_USER_INPUT_DATA,
};
use windows::core::{BOOL, GUID, HSTRING, IUnknown, Interface as _, PCWSTR, Ref, implement};

use rewall_model::Guid;

/// El grupo de todos los avisos de ReWALL: con la etiqueta, dice cuál es cada uno.
const GROUP: &str = "rewall";
/// El nombre del dato que se puede poner al día.
const FOOT: &str = "foot";
/// Lo que se lee de lo que dice un clic. ReWALL escribe menos de 30: más largo, no es suyo.
const MAX_ARGUMENTS: usize = 64;

const SKELETON: &str = r#"<toast><visual><binding template="ToastGeneric"><text placement="attribution">{foot}</text></binding></visual><actions/></toast>"#;

/// Un aviso, ya en palabras.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    /// El mismo aviso si es la misma etiqueta: el nuevo sustituye al anterior. Hasta 64 caracteres.
    pub tag: String,
    /// El título y hasta dos líneas más.
    pub lines: Vec<String>,
    /// La letra pequeña, que se puede poner al día sin volver a enseñarlo ([`Toasts::update`]).
    pub foot: String,
    /// Botones: lo que se lee y lo que llega al activador al pulsarlo.
    pub actions: Vec<(String, String)>,
    /// Lo que llega al pulsar el aviso; vacío, nada.
    pub launch: String,
}

fn document(toast: &Toast) -> windows::core::Result<XmlDocument> {
    let document = XmlDocument::new()?;
    document.LoadXml(&HSTRING::from(SKELETON))?;
    let root = document.DocumentElement()?;
    let first = |name: &str| -> windows::core::Result<IXmlNode> {
        document.GetElementsByTagName(&HSTRING::from(name))?.Item(0)
    };
    let binding = first("binding")?;
    let foot = binding.FirstChild()?;
    for line in &toast.lines {
        let text = document.CreateElement(&HSTRING::from("text"))?;
        let words = document.CreateTextNode(&HSTRING::from(line.as_str()))?;
        text.AppendChild(&words)?;
        binding.InsertBefore(&text, &foot)?;
    }
    let actions = first("actions")?;
    for (label, arguments) in &toast.actions {
        let action = document.CreateElement(&HSTRING::from("action"))?;
        for (name, value) in [
            ("content", label.as_str()),
            ("arguments", arguments.as_str()),
            ("activationType", "foreground"),
        ] {
            action.SetAttribute(&HSTRING::from(name), &HSTRING::from(value))?;
        }
        actions.AppendChild(&action)?;
    }
    if toast.actions.is_empty() {
        root.RemoveChild(&actions)?;
    }
    if !toast.launch.is_empty() {
        root.SetAttribute(
            &HSTRING::from("launch"),
            &HSTRING::from(toast.launch.as_str()),
        )?;
    }
    Ok(document)
}

fn data(foot: &str) -> windows::core::Result<NotificationData> {
    let data = NotificationData::new()?;
    data.Values()?
        .Insert(&HSTRING::from(FOOT), &HSTRING::from(foot))?;
    Ok(data)
}

/// Los avisos de una aplicación registrada con ese AUMID ([`crate::ui_setup::register_toasts`]).
#[derive(Debug, Clone)]
pub struct Toasts {
    aumid: HSTRING,
}

impl Toasts {
    pub fn new(aumid: &str) -> Self {
        Self {
            aumid: HSTRING::from(aumid),
        }
    }

    /// Lo enseña. Windows decide cómo: con "No molestar", va directo al centro de notificaciones.
    pub fn show(&self, toast: &Toast) -> windows::core::Result<()> {
        let notification = ToastNotification::CreateToastNotification(&document(toast)?)?;
        notification.SetTag(&HSTRING::from(toast.tag.as_str()))?;
        notification.SetGroup(&HSTRING::from(GROUP))?;
        notification.SetData(&data(&toast.foot)?)?;
        ToastNotificationManager::CreateToastNotifierWithId(&self.aumid)?.Show(&notification)
    }

    /// Quita todos los de este usuario del centro de notificaciones.
    pub fn clear(&self) -> windows::core::Result<()> {
        ToastNotificationManager::History()?.ClearWithId(&self.aumid)
    }

    /// Pone al día la letra pequeña del que tenga esa etiqueta. Si ya no está, no hace nada: no
    /// vuelve un aviso que el usuario ha cerrado.
    pub fn update(&self, tag: &str, foot: &str) -> windows::core::Result<()> {
        ToastNotificationManager::CreateToastNotifierWithId(&self.aumid)?.UpdateWithTagAndGroup(
            &data(foot)?,
            &HSTRING::from(tag),
            &HSTRING::from(GROUP),
        )?;
        Ok(())
    }
}

/// Prepara el proceso para hablar con Windows de avisos desde hilos que no sean el de la interfaz.
///
/// Mantiene el apartamento multihilo mientras viva el proceso, en lugar de iniciarlo en cada hilo: Windows
/// guarda la fábrica de cada clase de WinRT, y si al acabar un hilo se desmontara su apartamento, el
/// siguiente que la usara caería con una violación de acceso.
pub fn init_notification_thread() {
    // SAFETY: sin punteros. La referencia no se suelta nunca, a propósito.
    let _ = unsafe { CoIncrementMTAUsage() };
}

/// Lee lo que dice el clic, hasta [`MAX_ARGUMENTS`]. `None` si no hay nada o es más largo.
///
/// # Safety
///
/// `text` es nulo o apunta a UTF-16 terminado en cero.
unsafe fn bounded(text: PCWSTR) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for at in 0..=MAX_ARGUMENTS {
        // SAFETY: antes del cero, y no se pasa de él.
        let unit = unsafe { *text.0.add(at) };
        if unit == 0 {
            return String::from_utf16(&units).ok();
        }
        units.push(unit);
    }
    None
}

/// Lo que hace un clic. COM puede llamar desde cualquier hilo.
type Pressed = Arc<dyn Fn(&str) + Send + Sync>;

#[implement(INotificationActivationCallback)]
struct Activator {
    pressed: Pressed,
}

impl INotificationActivationCallback_Impl for Activator_Impl {
    fn Activate(
        &self,
        _aumid: &PCWSTR,
        arguments: &PCWSTR,
        _data: *const NOTIFICATION_USER_INPUT_DATA,
        _count: u32,
    ) -> windows::core::Result<()> {
        // SAFETY: COM entrega una cadena terminada en cero, o nulo.
        if let Some(arguments) = unsafe { bounded(*arguments) } {
            (self.pressed)(&arguments);
        }
        Ok(())
    }
}

#[implement(IClassFactory)]
struct Factory {
    pressed: Pressed,
}

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(
        &self,
        outer: Ref<IUnknown>,
        iid: *const GUID,
        object: *mut *mut c_void,
    ) -> windows::core::Result<()> {
        if object.is_null() {
            return Err(E_POINTER.into());
        }
        // SAFETY: `object` es la salida que pide COM.
        unsafe { *object = std::ptr::null_mut() };
        if !outer.is_null() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let callback: INotificationActivationCallback = Activator {
            pressed: Arc::clone(&self.pressed),
        }
        .into();
        // SAFETY: COM da un `iid` válido y una salida válida; `query` comprueba la interfaz.
        unsafe { callback.query(iid, object) }.ok()
    }

    fn LockServer(&self, _lock: BOOL) -> windows::core::Result<()> {
        Ok(())
    }
}

/// El activador registrado en este proceso, mientras viva.
pub struct ToastActivator {
    cookie: u32,
}

impl ToastActivator {
    /// Desde ahora, un clic en un aviso llama a `pressed`. Este hilo tiene que haber iniciado COM y, si
    /// es de un solo hilo, atender sus mensajes, que es por donde llegan las llamadas.
    ///
    /// Cualquier programa del usuario puede llamarlo con lo que quiera (N2): `pressed` no debe hacer
    /// con ello nada que deje pasar tráfico.
    pub fn register(
        clsid: Guid,
        pressed: impl Fn(&str) + Send + Sync + 'static,
    ) -> windows::core::Result<Self> {
        let factory: IClassFactory = Factory {
            pressed: Arc::new(pressed),
        }
        .into();
        let clsid = GUID::from_u128(clsid.to_u128());
        // SAFETY: el GUID y la fábrica viven durante la llamada; COM guarda su propia referencia.
        let cookie = unsafe {
            CoRegisterClassObject(&clsid, &factory, CLSCTX_LOCAL_SERVER, REGCLS_MULTIPLEUSE)
        }?;
        Ok(Self { cookie })
    }
}

impl Drop for ToastActivator {
    fn drop(&mut self) {
        // SAFETY: el número que dio `CoRegisterClassObject`, que solo se suelta aquí.
        let _ = unsafe { CoRevokeClassObject(self.cookie) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xml(toast: &Toast) -> String {
        init_notification_thread();
        let document = document(toast).expect("se escribe");
        document.GetXml().expect("se lee").to_string_lossy()
    }

    fn toast() -> Toast {
        Toast {
            tag: "p1".to_owned(),
            lines: vec![
                "a<image src=\"\\\\server\\share\\x.png\"/>&amp;".to_owned(),
                "]]></text><image src='x'/>".to_owned(),
            ],
            foot: "{foot}".to_owned(),
            actions: vec![(
                "\"/><action activationType=\"protocol\"".to_owned(),
                "mute=1".to_owned(),
            )],
            launch: "open=1".to_owned(),
        }
    }

    #[test]
    fn lo_de_fuera_es_texto_y_nunca_un_elemento_ni_una_imagen() {
        let toast = toast();
        let document = {
            init_notification_thread();
            document(&toast).expect("se escribe")
        };
        let count = |name: &str| {
            document
                .GetElementsByTagName(&HSTRING::from(name))
                .expect("se busca")
                .Length()
                .expect("se cuenta")
        };
        assert_eq!(count("image"), 0);
        assert_eq!(count("audio"), 0);
        assert_eq!(count("action"), 1);
        assert_eq!(count("text"), 3);
        let texts = document
            .GetElementsByTagName(&HSTRING::from("text"))
            .expect("los textos");
        for (at, line) in toast.lines.iter().enumerate() {
            let node = texts.Item(at as u32).expect("está");
            assert_eq!(node.InnerText().expect("texto").to_string_lossy(), *line);
        }
    }

    #[test]
    fn el_xml_no_pide_saltarse_no_molestar_ni_abre_enlaces() {
        let text = xml(&toast());
        assert!(!text.contains("scenario="), "{text}");
        assert!(!text.contains("protocol\">"), "{text}");
        assert!(text.contains("activationType=\"foreground\""), "{text}");
        assert!(text.contains("launch=\"open=1\""), "{text}");
    }

    #[test]
    fn sin_botones_ni_clic_no_hay_de_eso() {
        let text = xml(&Toast {
            actions: Vec::new(),
            launch: String::new(),
            ..toast()
        });
        assert!(!text.contains("<actions"), "{text}");
        assert!(!text.contains("launch="), "{text}");
    }

    /// Windows guarda en memoria la fábrica de cada clase de WinRT: si al acabar el hilo que la usó se
    /// desmontara su apartamento, el siguiente que la usara caería con una violación de acceso.
    #[test]
    fn siguen_funcionando_cuando_acaba_el_hilo_que_los_uso() {
        for _ in 0..3 {
            std::thread::spawn(|| {
                init_notification_thread();
                document(&toast()).expect("se escribe");
            })
            .join()
            .expect("acaba");
        }
    }

    #[test]
    fn lo_que_llega_del_clic_tiene_tope() {
        let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain([0]).collect() };
        let read = |text: &str| {
            let text = wide(text);
            // SAFETY: termina en cero y vive durante la llamada.
            unsafe { bounded(PCWSTR(text.as_ptr())) }
        };
        assert_eq!(read("mute=5").as_deref(), Some("mute=5"));
        assert_eq!(read(""), Some(String::new()));
        assert_eq!(read(&"a".repeat(64)).map(|s| s.len()), Some(64));
        assert_eq!(read(&"a".repeat(65)), None);
        // SAFETY: nulo está permitido.
        assert_eq!(unsafe { bounded(PCWSTR::null()) }, None);
    }
}
