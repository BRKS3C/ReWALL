//! La interfaz de ReWALL (`PLANS.md`, "Bandeja y ventana"): de momento, el icono de bandeja (R16).
//!
//! - [`state`]: lo que se sabe del servicio y de los bloqueos.
//! - [`link`]: la conexión con el servicio, que se rehace sola.
//! - [`live`]: esa conexión, por el named pipe.
//! - [`view`]: cómo se ve cada estado: icono, texto y menú.
//! - [`texts`]: los textos, en español e inglés (R42).
//!
//! Las llamadas a Windows están en `rewall_sys::ui`. `deny` y no `forbid`: el código que genera Slint
//! (prompt 32) no admite `forbid`; cada módulo propio sí lo lleva.

#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod link;
#[forbid(unsafe_code)]
pub mod live;
#[forbid(unsafe_code)]
pub mod state;
#[forbid(unsafe_code)]
pub mod texts;
#[forbid(unsafe_code)]
pub mod view;
