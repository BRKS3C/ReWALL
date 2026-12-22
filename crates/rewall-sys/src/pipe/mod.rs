//! El named pipe del servicio (`PLANS.md`, "Named pipe (fase 2)"; R30): el servidor, el cliente y la
//! comprobación de quién está al otro lado. Los mensajes son de `rewall-ipc`.
//!
//! **Servidor** ([`PipeServer`]):
//!
//! - Crea a la vez **todas** las instancias del pipe, tantas como clientes admite, y las reutiliza.
//!   La primera lleva `FILE_FLAG_FIRST_PIPE_INSTANCE`: si el nombre ya existe, falla. Como nunca las
//!   cierra hasta que para, el nombre no queda libre ni un momento para que lo coja otro.
//! - Su ACL (`security.rs`) deja a los usuarios de la sesión leer y escribir, pero no crear
//!   instancias. Un cliente de la red no entra (`PIPE_REJECT_REMOTE_CLIENTS` y la ACL).
//! - De cada cliente averigua el proceso, el programa, el usuario y la sesión ([`Peer`]) antes de
//!   entregarlo. Si algo no se sabe, lo desconecta.
//! - Todo tiene su tiempo límite, para el mensaje **entero** ([`Connection::within`]), y [`Stopper`]
//!   corta cualquier espera: un cliente lento o mudo no frena a los demás ni la parada.
//!
//! **Quién puede pedir un cambio**: solo la interfaz instalada ([`Peer::verify_ui`]), que da un
//! [`VerifiedUi`], lo único que acepta `rewall_ipc::UnverifiedChange::authorize`.
//!
//! **Cliente** ([`PipeClient`]): antes de leer o escribir nada comprueba que el servidor es el
//! servicio de ReWALL, y no le deja usar su identidad más que para consultarla.
//!
//! **Límite conocido** (D11 en `PLANS.md`): un programa con la misma cuenta del usuario puede manejar
//! la ventana de ReWALL o meterse en su proceso. Nada de esto lo impide.

mod client;
mod endpoint;
mod error;
mod peer;
pub(crate) mod security;
mod server;
mod stream;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
mod verify;

pub use client::PipeClient;
pub use endpoint::Endpoint;
#[cfg(any(test, feature = "test-support"))]
pub use endpoint::TestServer;
pub use error::{ConnectError, NotUi, ServerError};
pub use peer::Peer;
pub use server::{
    Connection, MAX_CLIENTS, MAX_CLIENTS_PER_USER, MESSAGE_LIMIT, PipeServer, Stopper,
};
pub use stream::PipeIo;
pub use verify::{Installation, UI_PROGRAM, VerifiedUi};

#[cfg(test)]
mod tests;
