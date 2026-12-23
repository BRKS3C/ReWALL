//! La interfaz de ReWALL (`PLANS.md`, "Bandeja y ventana"): el icono de bandeja (R16), los avisos (R14)
//! y la ventana de solo lectura (D18).
//!
//! - [`args`]: con qué se arranca el programa.
//! - [`backgrounds`]: la geometría de los fondos de la ventana.
//! - [`browse`]: qué enseña la ventana en cada caso.
//! - [`palette`]: sus colores.
//! - [`settings`]: el fondo y el tema que elige cada usuario.
//! - [`single`]: que solo haya una.
//! - [`state`]: lo que se sabe del servicio y de los bloqueos.
//! - [`link`]: la conexión con el servicio, que se rehace sola.
//! - [`live`]: esa conexión, por el named pipe.
//! - [`view`]: cómo se ve cada estado: icono, texto y menú.
//! - [`toast`]: qué dice cada aviso y qué significa lo que se pulsa en él.
//! - [`texts`]: los textos, en español e inglés (R42).
//!
//! Las llamadas a Windows están en `rewall_sys::ui`. `deny` y no `forbid`: el código que genera Slint
//! (prompt 32) no admite `forbid`; cada módulo propio sí lo lleva.

#![deny(unsafe_code)]

#[forbid(unsafe_code)]
pub mod args;
#[forbid(unsafe_code)]
pub mod backgrounds;
#[forbid(unsafe_code)]
pub mod browse;
#[forbid(unsafe_code)]
pub mod link;
#[forbid(unsafe_code)]
pub mod live;
#[forbid(unsafe_code)]
pub mod palette;
#[forbid(unsafe_code)]
pub mod settings;
#[forbid(unsafe_code)]
pub mod single;
#[forbid(unsafe_code)]
pub mod state;
#[forbid(unsafe_code)]
pub mod texts;
#[forbid(unsafe_code)]
pub mod toast;
#[forbid(unsafe_code)]
pub mod view;
