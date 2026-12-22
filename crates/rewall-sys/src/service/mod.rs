//! El servicio de Windows de ReWALL: serlo ([`run`]) y crearlo, arrancarlo, pararlo y quitarlo
//! ([`Service`]), y lo que apunta en su clave del registro ([`set_parameter`]). Preguntar por un servicio
//! cualquiera es cosa de `services.rs`.
//!
//! Aquí no se decide nada del servicio (nombre, privilegios, esperas): lo dice quien llama, en
//! [`NewService`].

mod error;
mod host;
mod manage;
mod parameters;

pub use error::ServiceError;
pub use host::{Body, Host, run};
pub use manage::{NewService, Service, State, Status, quoted, wait_gone};
pub use parameters::{parameter, set_parameter};
