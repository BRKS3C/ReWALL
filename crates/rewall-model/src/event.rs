//! Eventos de red de WFP (`FWPM_NET_EVENT5`): lo que ReWALL necesita de un descarte.

use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Hora en UTC, como `FILETIME`: intervalos de 100 ns desde el 1601-01-01 UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UtcTime(pub u64);

const SECS_1601_TO_1970: i64 = 11_644_473_600;
const TICKS_PER_SEC: u64 = 10_000_000;

impl UtcTime {
    pub fn from_filetime(ticks: u64) -> Self {
        Self(ticks)
    }

    /// Desde segundos Unix (desde 1970-01-01 UTC). Antes de 1601 se queda en 1601.
    pub fn from_unix_seconds(secs: i64) -> Self {
        let since_1601 = u64::try_from(secs.saturating_add(SECS_1601_TO_1970)).unwrap_or(0);
        Self(since_1601.saturating_mul(TICKS_PER_SEC))
    }

    /// Desde la hora del reloj del sistema. Antes de 1970 se queda en 1970.
    pub fn from_system_time(time: SystemTime) -> Self {
        let since_1970 = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        let ticks = u64::try_from(since_1970.as_nanos() / 100).unwrap_or(u64::MAX);
        Self(Self::from_unix_seconds(0).0.saturating_add(ticks))
    }

    /// Segundos Unix (puede ser negativo antes de 1970).
    pub fn unix_seconds(self) -> i64 {
        // `u64::MAX / 10^7` cabe de sobra en un i64.
        (self.0 / TICKS_PER_SEC) as i64 - SECS_1601_TO_1970
    }
}

/// `AAAA-MM-DD hh:mm:ss UTC`.
impl fmt::Display for UtcTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.unix_seconds();
        let (y, m, d) = civil_from_days(secs.div_euclid(86_400));
        let rem = secs.rem_euclid(86_400);
        write!(
            f,
            "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }
}

/// Días desde 1970-01-01 a fecha civil (algoritmo de Howard Hinnant).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    // Los rangos están acotados por el algoritmo: día 1..=31 y mes 1..=12.
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Dirección de un descarte (`msFwpDirection`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Inbound,
    Outbound,
    Forward,
    Other(u32),
}

impl Direction {
    /// `FWP_DIRECTION_IN` 0x3900, `FWP_DIRECTION_OUT` 0x3901 y `FWP_DIRECTION_FORWARD`
    /// 0x3902.
    pub fn from_raw(value: u32) -> Self {
        match value {
            0x3900 => Self::Inbound,
            0x3901 => Self::Outbound,
            0x3902 => Self::Forward,
            other => Self::Other(other),
        }
    }
}

/// `FWPM_NET_EVENT_TYPE_CLASSIFY_DROP`.
pub const NET_EVENT_TYPE_CLASSIFY_DROP: u32 = 3;
/// `FWPM_NET_EVENT_TYPE_CAPABILITY_DROP`.
pub const NET_EVENT_TYPE_CAPABILITY_DROP: u32 = 7;

/// Tipo de evento, con los datos propios de cada uno.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetEventKind {
    /// Un filtro descartó el tráfico (`FWPM_NET_EVENT_CLASSIFY_DROP2`).
    ClassifyDrop {
        /// El `filterId` (LUID) del filtro que descartó: se resuelve en la foto del momento.
        filter_id: u64,
        /// El `layerId` numérico de la capa.
        layer_id: u16,
        direction: Direction,
        is_loopback: bool,
        #[serde(default)]
        reauth_reason: u32,
        #[serde(default)]
        original_profile: u32,
        #[serde(default)]
        current_profile: u32,
    },
    /// Descarte por falta de capacidad de una app de la Store
    /// (`FWPM_NET_EVENT_CAPABILITY_DROP0`).
    CapabilityDrop {
        /// `FWPM_APPC_NETWORK_CAPABILITY_TYPE`.
        capability: u32,
        filter_id: u64,
        is_loopback: bool,
    },
    /// Cualquier otro tipo de `FWPM_NET_EVENT_TYPE`, con su número.
    Other(u32),
}

/// Un evento de red. Los campos de la cabecera que el evento no marca como válidos
/// (`FWPM_NET_EVENT_FLAG_*`) quedan en `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEvent {
    pub time: UtcTime,
    pub kind: NetEventKind,
    /// Protocolo IP: 6 TCP, 17 UDP…
    #[serde(default)]
    pub ip_protocol: Option<u8>,
    #[serde(default)]
    pub local_addr: Option<IpAddr>,
    #[serde(default)]
    pub remote_addr: Option<IpAddr>,
    #[serde(default)]
    pub local_port: Option<u16>,
    #[serde(default)]
    pub remote_port: Option<u16>,
    /// Ruta NT del programa (`\device\harddiskvolume3\…`).
    #[serde(default)]
    pub app_id: Option<String>,
    /// SID del usuario (`S-1-5-…`).
    #[serde(default)]
    pub user_sid: Option<String>,
    /// SID del paquete, en las apps de la Store.
    #[serde(default)]
    pub package_sid: Option<String>,
}

impl NetEvent {
    /// El `filterId` del filtro que descartó, si es un descarte.
    pub fn filter_id(&self) -> Option<u64> {
        match self.kind {
            NetEventKind::ClassifyDrop { filter_id, .. }
            | NetEventKind::CapabilityDrop { filter_id, .. } => Some(filter_id),
            NetEventKind::Other(_) => None,
        }
    }
}

/// Bits de `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` (`fwpmtypes.h`): qué registra WFP
/// además de lo de siempre (de salida, todo; de entrada, solo unicast).
pub mod keywords {
    /// `FWPM_NET_EVENT_KEYWORD_INBOUND_MCAST`: descartes de multicast de entrada.
    pub const INBOUND_MCAST: u32 = 0x1;
    /// `FWPM_NET_EVENT_KEYWORD_INBOUND_BCAST`: descartes de broadcast de entrada.
    pub const INBOUND_BCAST: u32 = 0x2;
    /// `FWPM_NET_EVENT_KEYWORD_CAPABILITY_DROP`: descartes por capacidades de apps de la Store.
    pub const CAPABILITY_DROP: u32 = 0x4;
    /// `FWPM_NET_EVENT_KEYWORD_CAPABILITY_ALLOW`: permisos por capacidades.
    pub const CAPABILITY_ALLOW: u32 = 0x8;
    /// `FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW`: también lo que se permite.
    pub const CLASSIFY_ALLOW: u32 = 0x10;
    /// `FWPM_NET_EVENT_KEYWORD_PORT_SCANNING_DROP`: descartes contra el escaneo de puertos.
    pub const PORT_SCANNING_DROP: u32 = 0x20;

    /// Los bits conocidos con su nombre corto, en orden.
    pub const NAMES: &[(u32, &str)] = &[
        (INBOUND_MCAST, "INBOUND_MCAST"),
        (INBOUND_BCAST, "INBOUND_BCAST"),
        (CAPABILITY_DROP, "CAPABILITY_DROP"),
        (CAPABILITY_ALLOW, "CAPABILITY_ALLOW"),
        (CLASSIFY_ALLOW, "CLASSIFY_ALLOW"),
        (PORT_SCANNING_DROP, "PORT_SCANNING_DROP"),
    ];
}

/// Estado de la recogida de eventos de red de WFP (requisito R09), tal como lo dan las
/// opciones del motor. Leerlo no cambia nada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCollectionStatus {
    /// `FWPM_ENGINE_COLLECT_NET_EVENTS`: 0 apagada; cualquier otro valor (1 por defecto),
    /// activada. `None` si WFP no dio un `FWP_UINT32`.
    pub collect_net_events: Option<u32>,
    /// `FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS` ([`keywords`]): 0 por defecto. `None` si
    /// WFP no dio un `FWP_UINT32`.
    pub keywords: Option<u32>,
}

impl EventCollectionStatus {
    /// `Some(true)` si WFP registra los descartes (lo normal), `Some(false)` si la recogida
    /// está apagada y `None` si no se sabe.
    pub fn is_collecting(&self) -> Option<bool> {
        self.collect_net_events.map(|value| value != 0)
    }

    /// `true` si las palabras clave son las de fábrica (0).
    pub fn has_default_keywords(&self) -> bool {
        self.keywords == Some(0)
    }

    /// Los nombres de los bits de palabras clave activos; los que no se conocen salen como
    /// `0x…`.
    pub fn keyword_names(&self) -> Vec<String> {
        let Some(value) = self.keywords else {
            return Vec::new();
        };
        let mut names = Vec::new();
        let mut known = 0;
        for &(bit, name) in keywords::NAMES {
            known |= bit;
            if value & bit != 0 {
                names.push(name.to_owned());
            }
        }
        let unknown = value & !known;
        if unknown != 0 {
            names.push(format!("0x{unknown:X}"));
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(
            UtcTime::from_filetime(116_444_736_000_000_000).to_string(),
            "1970-01-01 00:00:00 UTC"
        );
        // 2026-12-18 16:56:54 UTC = 1797613014 s Unix.
        let t = UtcTime::from_unix_seconds(1_797_613_014);
        assert_eq!(t.to_string(), "2026-12-18 16:56:54 UTC");
        assert_eq!(t.unix_seconds(), 1_797_613_014);
        assert_eq!(UtcTime(0).to_string(), "1601-01-01 00:00:00 UTC");
        assert_eq!(UtcTime::from_unix_seconds(i64::MIN), UtcTime(0));
        // 2024-02-29: año bisiesto.
        assert_eq!(
            UtcTime::from_unix_seconds(1_709_164_800).to_string(),
            "2024-02-29 00:00:00 UTC"
        );
    }

    #[test]
    fn estado_de_la_recogida() {
        // Lo de fábrica: activada y sin palabras clave.
        let default = EventCollectionStatus {
            collect_net_events: Some(1),
            keywords: Some(0),
        };
        assert_eq!(default.is_collecting(), Some(true));
        assert!(default.has_default_keywords());
        assert!(default.keyword_names().is_empty());

        // Lo que se vio en este PC el 2026-12-18 (prompt 02): 0x23.
        let seen = EventCollectionStatus {
            collect_net_events: Some(1),
            keywords: Some(0x23),
        };
        assert!(!seen.has_default_keywords());
        assert_eq!(
            seen.keyword_names(),
            ["INBOUND_MCAST", "INBOUND_BCAST", "PORT_SCANNING_DROP"]
        );

        // Apagada, con un bit que el modelo no conoce, y sin saber nada.
        let off = EventCollectionStatus {
            collect_net_events: Some(0),
            keywords: Some(0x104),
        };
        assert_eq!(off.is_collecting(), Some(false));
        assert_eq!(off.keyword_names(), ["CAPABILITY_DROP", "0x100"]);
        let unknown = EventCollectionStatus {
            collect_net_events: None,
            keywords: None,
        };
        assert_eq!(unknown.is_collecting(), None);
        assert!(!unknown.has_default_keywords());
        assert!(unknown.keyword_names().is_empty());
    }

    #[test]
    fn la_hora_del_sistema_pasa_a_filetime() {
        use std::time::Duration;

        let time = UNIX_EPOCH + Duration::new(1_797_613_014, 1_500);
        assert_eq!(
            UtcTime::from_system_time(time),
            UtcTime(UtcTime::from_unix_seconds(1_797_613_014).0 + 15)
        );
        assert_eq!(
            UtcTime::from_system_time(UNIX_EPOCH - Duration::from_secs(1)),
            UtcTime::from_unix_seconds(0)
        );
    }

    #[test]
    fn directions() {
        assert_eq!(Direction::from_raw(0x3900), Direction::Inbound);
        assert_eq!(Direction::from_raw(0x3901), Direction::Outbound);
        assert_eq!(Direction::from_raw(0x3902), Direction::Forward);
        assert_eq!(Direction::from_raw(1), Direction::Other(1));
    }

    #[test]
    fn serde_round_trip() {
        let event = NetEvent {
            time: UtcTime::from_unix_seconds(1_797_613_014),
            kind: NetEventKind::ClassifyDrop {
                filter_id: 90255,
                layer_id: 48,
                direction: Direction::Outbound,
                is_loopback: false,
                reauth_reason: 0,
                original_profile: 0,
                current_profile: 0,
            },
            ip_protocol: Some(6),
            local_addr: Some("192.0.2.10".parse().unwrap()),
            remote_addr: Some("192.0.2.1".parse().unwrap()),
            local_port: Some(50000),
            remote_port: Some(443),
            app_id: Some("\\device\\harddiskvolume3\\x.exe".into()),
            user_sid: Some("S-1-5-18".into()),
            package_sid: None,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<NetEvent>(&json).unwrap(), event);
    }
}
