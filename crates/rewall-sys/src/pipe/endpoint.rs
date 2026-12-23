//! Qué pipe es y quién tiene que estar al otro lado.

use windows::core::HSTRING;

use super::error::ConnectError;
use crate::security::is_trusted_owner;
use crate::services;

/// El nombre del pipe y el servicio que lo crea. El de ReWALL es [`Self::rewall`]; los tests usan otros.
#[derive(Debug, Clone)]
pub struct Endpoint {
    path: HSTRING,
    server: Server,
    /// Solo en los tests sin administrador: el SID del usuario, que hace de servidor.
    account: Option<String>,
}

/// Quién crea el pipe.
#[derive(Debug, Clone)]
enum Server {
    /// El servicio de Windows con este nombre.
    Service(String),
    #[cfg(any(test, feature = "test-support"))]
    Process(u32),
}

/// Quién hace de servidor en un test.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone)]
pub enum TestServer {
    /// Un servicio de verdad, con otro nombre.
    Service(String),
    /// El proceso con ese número, **elevado**: el pipe es igual que el del servicio.
    Elevated(u32),
    /// El proceso con ese número, de este mismo usuario y sin elevar. El pipe es del usuario, que
    /// tiene control total además de lo que dice la ACL de ReWALL.
    ThisUser(u32),
}

impl Endpoint {
    /// El de ReWALL: `\\.\pipe\ReWALL`, del servicio `ReWALL`.
    pub fn rewall() -> Self {
        Self::of_service("ReWALL")
    }

    /// El del servicio `name`: cada uno tiene el suyo, con su nombre, así que un servicio de prueba no
    /// toca nunca el de una instalación.
    pub fn of_service(name: &str) -> Self {
        Self {
            path: pipe_path(name),
            server: Server::Service(name.to_owned()),
            account: None,
        }
    }

    /// Uno de los tests. `name` empieza por `ReWALL-test`: nunca es el de una instalación.
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::expect_used, reason = "solo lo usan los tests")]
    pub fn for_tests(name: &str, server: TestServer) -> Self {
        assert!(name.starts_with("ReWALL-test"), "{name}");
        let account = matches!(server, TestServer::ThisUser(_)).then(|| {
            crate::token::Token::of_this_process()
                .and_then(|token| token.user())
                .expect("se sabe quién es este usuario")
        });
        Self {
            path: pipe_path(name),
            server: match server {
                TestServer::Service(name) => Server::Service(name),
                TestServer::Elevated(pid) | TestServer::ThisUser(pid) => Server::Process(pid),
            },
            account,
        }
    }

    pub(super) fn path(&self) -> &HSTRING {
        &self.path
    }

    pub(super) fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// ¿Es el servicio de ReWALL un pipe de `owner` cuyo servidor es el proceso `pid`? Hacen falta las
    /// dos cosas:
    ///
    /// - **El dueño**: solo el sistema o un administrador puede crear un pipe a su nombre. El número de
    ///   proceso no basta, porque se reutiliza: uno falso podría dejar su pipe abierto en otro proceso,
    ///   terminar, y que el servicio arrancara con su mismo número.
    /// - **El proceso** es ahora mismo el del servicio.
    pub(super) fn check_server(&self, owner: &str, pid: u32) -> Result<(), ConnectError> {
        if !is_trusted_owner(owner) && self.account.as_deref() != Some(owner) {
            return Err(ConnectError::NotTheService);
        }
        let expected = match &self.server {
            Server::Service(name) => {
                services::service_process(name).map_err(ConnectError::Unverified)?
            }
            #[cfg(any(test, feature = "test-support"))]
            Server::Process(pid) => Some(*pid),
        };
        if expected == Some(pid) {
            Ok(())
        } else {
            Err(ConnectError::NotTheService)
        }
    }
}

fn pipe_path(name: &str) -> HSTRING {
    HSTRING::from(format!(r"\\.\pipe\{name}"))
}
