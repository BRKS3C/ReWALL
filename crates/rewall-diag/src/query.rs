//! La consulta del simulador ([`Query`]) y la lógica de tres valores ([`Truth`]).
//!
//! Una consulta es lo que se sabe de una conexión: el programa, el protocolo, las direcciones y
//! los puertos, la dirección del tráfico, el SID del paquete y si es loopback. Cada dato es
//! opcional: una condición que mira un dato que no se sabe da [`Truth::Depends`].

use std::net::IpAddr;

use rewall_model::{Direction, NetEvent, NetEventKind};
use serde::{Deserialize, Serialize};

/// SID nulo: el `ALE_PACKAGE_ID` de un programa que no es una app de la Store (no se ejecuta en
/// un AppContainer). Los filtros de Windows lo usan así: "UWP Default Outbound Block Rule" se
/// aplica a `ALE_PACKAGE_ID` distinto de `S-1-0-0`.
pub const NULL_SID: &str = "S-1-0-0";

/// Lo que se sabe de una conexión.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Query {
    /// Ruta NT del programa (`\device\harddiskvolume2\…`), como la da WFP.
    pub app_id: Option<String>,
    /// Protocolo IP: 6 TCP, 17 UDP…
    pub ip_protocol: Option<u8>,
    pub local_addr: Option<IpAddr>,
    pub local_port: Option<u16>,
    pub remote_addr: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub direction: Option<Direction>,
    /// SID del paquete: el de la app de la Store o [`NULL_SID`] si no lo es.
    pub package_sid: Option<String>,
    /// Si la conexión es loopback (al propio equipo).
    pub loopback: Option<bool>,
}

impl Query {
    /// La consulta por defecto de un programa (`PLANS.md`, "Entradas", punto 2): salida TCP a un
    /// destino de internet cualquiera, que no es loopback, desde un programa de escritorio (sin
    /// paquete). El destino y los puertos quedan sin saber.
    pub fn outbound_tcp(app_id: impl Into<String>) -> Self {
        Self {
            app_id: Some(app_id.into()),
            ip_protocol: Some(6),
            direction: Some(Direction::Outbound),
            package_sid: Some(NULL_SID.to_owned()),
            loopback: Some(false),
            ..Self::default()
        }
    }

    /// Lo que dice un evento de descarte de su conexión.
    pub fn from_event(event: &NetEvent) -> Self {
        let (direction, loopback) = match event.kind {
            NetEventKind::ClassifyDrop {
                direction,
                is_loopback,
                ..
            } => (Some(direction), Some(is_loopback)),
            NetEventKind::CapabilityDrop { is_loopback, .. } => (None, Some(is_loopback)),
            NetEventKind::Other(_) => (None, None),
        };
        Self {
            app_id: event.app_id.clone().filter(|a| !a.is_empty()),
            ip_protocol: event.ip_protocol,
            local_addr: event.local_addr,
            local_port: event.local_port,
            remote_addr: event.remote_addr,
            remote_port: event.remote_port,
            direction,
            package_sid: event.package_sid.clone(),
            loopback,
        }
    }
}

/// Lógica de tres valores: una condición se cumple, no se cumple o depende de algo que no se
/// sabe (por ejemplo, del destino si no se da).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Truth {
    Yes,
    No,
    Depends,
}

impl Truth {
    pub fn from_bool(value: bool) -> Self {
        if value { Self::Yes } else { Self::No }
    }

    /// O de tres valores: basta un `Yes`; `No` solo si los dos son `No`.
    #[must_use]
    pub fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Yes, _) | (_, Self::Yes) => Self::Yes,
            (Self::No, Self::No) => Self::No,
            _ => Self::Depends,
        }
    }

    /// Y de tres valores: basta un `No`; `Yes` solo si los dos son `Yes`.
    #[must_use]
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::No, _) | (_, Self::No) => Self::No,
            (Self::Yes, Self::Yes) => Self::Yes,
            _ => Self::Depends,
        }
    }

    /// Negación: `Depends` sigue siendo `Depends`.
    #[must_use]
    pub fn negate(self) -> Self {
        match self {
            Self::Yes => Self::No,
            Self::No => Self::Yes,
            Self::Depends => Self::Depends,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Truth::{Depends as D, No as N, Yes as Y};

    #[test]
    fn tablas_de_verdad_de_tres_valores() {
        // (a, b, a O b, a Y b), con las nueve combinaciones.
        let cases = [
            (Y, Y, Y, Y),
            (Y, N, Y, N),
            (Y, D, Y, D),
            (N, Y, Y, N),
            (N, N, N, N),
            (N, D, D, N),
            (D, Y, Y, D),
            (D, N, D, N),
            (D, D, D, D),
        ];
        for (a, b, or, and) in cases {
            assert_eq!(a.or(b), or, "{a:?} O {b:?}");
            assert_eq!(a.and(b), and, "{a:?} Y {b:?}");
        }
        assert_eq!(Y.negate(), N);
        assert_eq!(N.negate(), Y);
        assert_eq!(D.negate(), D);
        assert_eq!(Truth::from_bool(true), Y);
        assert_eq!(Truth::from_bool(false), N);
    }

    #[test]
    fn consulta_por_defecto_y_desde_un_evento() {
        let q = Query::outbound_tcp(r"\device\harddiskvolume2\x.exe");
        assert_eq!(q.ip_protocol, Some(6));
        assert_eq!(q.direction, Some(Direction::Outbound));
        assert_eq!(q.package_sid.as_deref(), Some(NULL_SID));
        assert_eq!(q.loopback, Some(false));
        assert_eq!(q.remote_addr, None);
        assert_eq!(q.remote_port, None);

        let event = NetEvent {
            time: rewall_model::UtcTime(0),
            kind: NetEventKind::ClassifyDrop {
                filter_id: 1,
                layer_id: 48,
                direction: Direction::Outbound,
                is_loopback: true,
                reauth_reason: 0,
                original_profile: 0,
                current_profile: 0,
            },
            ip_protocol: Some(17),
            local_addr: None,
            remote_addr: Some("192.0.2.1".parse().unwrap()),
            local_port: Some(5000),
            remote_port: Some(53),
            app_id: Some(String::new()),
            user_sid: None,
            package_sid: None,
        };
        let q = Query::from_event(&event);
        assert_eq!(q.app_id, None, "un appId vacío no es un programa");
        assert_eq!(q.ip_protocol, Some(17));
        assert_eq!(q.remote_port, Some(53));
        assert_eq!(q.loopback, Some(true));
        assert_eq!(q.direction, Some(Direction::Outbound));
    }
}
