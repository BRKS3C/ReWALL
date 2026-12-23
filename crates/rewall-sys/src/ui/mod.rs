//! La parte de Windows de la interfaz (R16, R39): el icono de bandeja, su menú propio con acrílico (D23),
//! accesible con lector de pantalla, los avisos (`toast`), la instancia única y de dónde se cargan las DLL. Solo con la
//! *feature* `ui`, que activa `rewall-ui` y no el servicio.
//!
//! Quien la usa dice cómo se ve ([`View`]) y qué hace cada orden ([`App`]); aquí no hay textos.

mod accessible;
mod canvas;
mod ico;
mod menu;
mod process;
mod theme;
mod toast;
mod tray;
mod window;

pub use menu::{Picture, picture};
pub use process::{
    SingleInstance, allow_service_to_identify, has_medium_integrity, own_image, release_memory,
    restrict_dll_search,
};
pub use toast::{Toast, ToastActivator, Toasts, init_notification_thread};
pub use tray::{Waker, run};
pub use window::{
    Appearance, HighContrast, HostEvent, Rgb, WINDOW_CLASS, WindowHost, allow_foreground,
    appearance, ask_window, bring_to_front, fit_to_screen, local_app_data, local_time, set_mica,
    style_title_bar,
};

/// Cómo se ve la bandeja ahora.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// El contenido de un `.ico`, del que sale el icono al tamaño que toque y el del menú.
    pub icon: &'static [u8],
    pub tooltip: String,
    pub menu: Menu,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    pub title: String,
    /// La línea de estado, debajo del título.
    pub status: String,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Item {
        id: u32,
        /// Un glifo de Segoe Fluent Icons o de Segoe MDL2 Assets.
        glyph: char,
        label: String,
        enabled: bool,
    },
    Separator,
}

/// Lo que hay detrás del icono. Todo se llama desde el hilo de [`run`].
pub trait App {
    fn view(&self) -> View;

    /// Se va a enseñar el menú.
    fn menu_opened(&self) {}

    /// Se ha cerrado el menú.
    fn menu_closed(&self) {}

    /// Se va a desinstalar ReWALL: lo que haya que recoger de este usuario antes de cerrarse.
    fn uninstalling(&self) {}

    /// Se ha pulsado el icono, o Intro sobre él.
    fn activate(&self) {}

    /// Se ha elegido una orden activada.
    fn choose(&self, id: u32) -> Flow;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Continue,
    Exit,
}
