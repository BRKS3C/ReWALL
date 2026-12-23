//! Separar el ruido de lo que importa (requisito R08) y agrupar los descartes repetidos.
//!
//! Para "¿por qué este programa no tiene internet?" **importa** un descarte que trae su
//! programa (`appId`) en una capa que decide conexiones: `ALE_AUTH_CONNECT` (salida),
//! `ALE_AUTH_RECV_ACCEPT` (entrada a un programa que escucha), `ALE_RESOURCE_ASSIGNMENT`
//! (abrir un puerto) o `ALE_AUTH_LISTEN` (ponerse a escuchar), en v4 o v6. Un descarte por
//! falta de capacidad de una app de la Store también importa si trae su programa.
//!
//! **Es ruido** (se agrupa y se enseña aparte), con su motivo ([`NoiseReason`]):
//! - lo que no es un descarte;
//! - los callouts contra el escaneo de puertos (`INBOUND_TRANSPORT_*_DISCARD` o un callout
//!   `…_SILENT_DROP`): paquetes que llegan a puertos ya cerrados;
//! - el descubrimiento de la red local que entra (SSDP, mDNS, LLMNR, NetBIOS, WS-Discovery) y
//!   el multicast o broadcast de entrada, aunque traiga programa (`svchost.exe`);
//! - lo que no trae programa, de entrada o no;
//! - lo que trae programa pero en otra capa (`ALE_FLOW_ESTABLISHED`, transporte, las
//!   `*_DISCARD`…).
//!
//! Ante la duda, importa: un descarte con programa en una capa que la foto no conoce se
//! enseña, porque esconder un bloqueo real es peor que enseñar uno de más.
//!
//! Así se vio en este PC (`SKILLS.md`, prueba de concepto `wfp-read`): casi todo eran descartes
//! de entrada sin `appId` del Firewall de Windows ("Port scan" y "Query User" sobre SSDP y
//! NetBIOS).

use std::collections::HashMap;
use std::net::IpAddr;

use rewall_model::layer::{KnownLayer, layer_by_key};
use rewall_model::wellknown as wk;
use rewall_model::{Direction, Filter, Key, NetEvent, NetEventKind, UtcTime, WfpSnapshot};
use serde::{Deserialize, Serialize};

use crate::Diagnosis;

/// Lo que es un evento para "¿por qué este programa no tiene internet?".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventClass {
    /// Un descarte que puede dejar sin red a un programa: hay que explicarlo.
    Relevant,
    /// Ruido, con su motivo: se agrupa y se enseña aparte.
    Noise(NoiseReason),
}

impl EventClass {
    pub fn is_relevant(self) -> bool {
        self == Self::Relevant
    }
}

/// Por qué un evento es ruido.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoiseReason {
    /// No es un descarte (un permiso, un fallo de IKE o de IPsec…).
    NotADrop,
    /// Un callout contra el escaneo de puertos: actúa en `INBOUND_TRANSPORT_*_DISCARD` sobre
    /// paquetes que llegan a puertos ya cerrados, o es un callout `…_SILENT_DROP`.
    PortScan,
    /// Descubrimiento de la red local que entra (SSDP, mDNS, LLMNR, NetBIOS, WS-Discovery) o
    /// multicast y broadcast de entrada.
    LocalDiscovery,
    /// De entrada y sin programa (`appId`).
    InboundWithoutApp,
    /// Sin programa, de salida o sin dirección conocida.
    WithoutApp,
    /// Con programa, pero en una capa que no decide conexiones.
    OtherLayer,
}

/// Puertos UDP del descubrimiento de la red local: NetBIOS (137 y 138), SSDP (1900),
/// WS-Discovery (3702), mDNS (5353) y LLMNR (5355).
pub const LOCAL_DISCOVERY_UDP_PORTS: [u16; 6] = [137, 138, 1900, 3702, 5353, 5355];

/// Prefijos (sin `FWPM_LAYER_`) de las capas que deciden conexiones.
const CONNECTION_LAYERS: [&str; 4] = [
    "ALE_AUTH_CONNECT_",
    "ALE_AUTH_RECV_ACCEPT_",
    "ALE_RESOURCE_ASSIGNMENT_",
    "ALE_AUTH_LISTEN_",
];

const UDP: u8 = 17;

fn is_connection_layer(layer: &KnownLayer) -> bool {
    !layer.is_discard()
        && CONNECTION_LAYERS
            .iter()
            .any(|prefix| layer.short_name().starts_with(prefix))
}

/// Si el tráfico entraba: por la dirección del descarte o, si no se sabe, por la capa.
fn is_inbound(direction: Direction, layer: Option<&KnownLayer>) -> bool {
    match direction {
        Direction::Inbound => true,
        Direction::Outbound | Direction::Forward => false,
        Direction::Other(_) => layer.is_some_and(|l| {
            let name = l.short_name();
            name.starts_with("ALE_AUTH_RECV_ACCEPT_") || name.starts_with("INBOUND_")
        }),
    }
}

/// Si lo bloqueado venía de fuera: una conexión que entraba, o ponerse a escuchar. Esas no avisan (D28).
pub fn is_inbound_block(diagnosis: &Diagnosis) -> bool {
    let layer = diagnosis.layer.as_ref().and_then(|l| l.key.guid());
    let layer = layer.and_then(layer_by_key);
    if layer.is_some_and(|l| l.short_name().starts_with("ALE_AUTH_LISTEN_")) {
        return true;
    }
    let direction = diagnosis.connection.as_ref().and_then(|c| c.direction);
    is_inbound(direction.unwrap_or(Direction::Other(0)), layer)
}

fn is_silent_drop_callout(filter: &Filter) -> bool {
    filter.action.action_type.is_callout()
        && filter
            .action
            .callout_key
            .as_ref()
            .and_then(Key::guid)
            .is_some_and(|g| {
                g == wk::FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP
                    || g == wk::FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP
            })
}

fn is_port_scan(layer: Option<&KnownLayer>, filter: Option<&Filter>) -> bool {
    layer.is_some_and(|l| l.is_discard() && l.short_name().starts_with("INBOUND_TRANSPORT_"))
        || filter.is_some_and(is_silent_drop_callout)
}

fn is_multicast_or_broadcast(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

/// Descubrimiento de la red local, mirando un tráfico que entra: va a una dirección multicast
/// o broadcast, o es UDP de o hacia un puerto de descubrimiento.
fn is_local_discovery(event: &NetEvent) -> bool {
    let to_group = event.local_addr.is_some_and(is_multicast_or_broadcast);
    let discovery_port = event.ip_protocol == Some(UDP)
        && [event.local_port, event.remote_port]
            .into_iter()
            .flatten()
            .any(|port| LOCAL_DISCOVERY_UDP_PORTS.contains(&port));
    to_group || discovery_port
}

fn has_app(event: &NetEvent) -> bool {
    event.app_id.as_deref().is_some_and(|app| !app.is_empty())
}

/// Si un evento importa o es ruido, con la foto del momento para saber su capa y su filtro.
pub fn classify_event(event: &NetEvent, snapshot: &WfpSnapshot) -> EventClass {
    use NoiseReason as N;
    let (filter_id, layer_id, direction) = match &event.kind {
        NetEventKind::Other(_) => return EventClass::Noise(N::NotADrop),
        NetEventKind::CapabilityDrop { .. } => {
            return if has_app(event) {
                EventClass::Relevant
            } else {
                EventClass::Noise(N::WithoutApp)
            };
        }
        NetEventKind::ClassifyDrop {
            filter_id,
            layer_id,
            direction,
            ..
        } => (*filter_id, *layer_id, *direction),
    };
    let info = snapshot.layer_by_id(layer_id);
    let layer = info.and_then(|l| l.key.guid()).and_then(layer_by_key);
    if is_port_scan(layer, snapshot.filter_by_id(filter_id)) {
        return EventClass::Noise(N::PortScan);
    }
    let inbound = is_inbound(direction, layer);
    if inbound && is_local_discovery(event) {
        return EventClass::Noise(N::LocalDiscovery);
    }
    if !has_app(event) {
        return EventClass::Noise(if inbound {
            N::InboundWithoutApp
        } else {
            N::WithoutApp
        });
    }
    match (info, layer) {
        (_, Some(layer)) if is_connection_layer(layer) => EventClass::Relevant,
        // La capa existe, pero no decide conexiones.
        (Some(_), _) => EventClass::Noise(N::OtherLayer),
        // La foto no conoce la capa: ante la duda, se enseña.
        (None, _) => EventClass::Relevant,
    }
}

/// Adónde iba el tráfico: el extremo remoto si salía y el local si entraba.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Destination {
    /// Protocolo IP: 6 TCP, 17 UDP…
    pub protocol: Option<u8>,
    pub addr: Option<IpAddr>,
    pub port: Option<u16>,
}

impl Destination {
    pub fn of(event: &NetEvent) -> Self {
        let inbound = matches!(
            event.kind,
            NetEventKind::ClassifyDrop {
                direction: Direction::Inbound,
                ..
            }
        );
        let (addr, port) = if inbound {
            (event.local_addr, event.local_port)
        } else {
            (event.remote_addr, event.remote_port)
        };
        Self {
            protocol: event.ip_protocol,
            addr,
            port,
        }
    }
}

/// Si el filtro que descartó no está en la foto (caso G). Solo quiere decir que **ya no existe** si
/// la foto es posterior al descarte: si es anterior, el filtro puede ser nuevo.
pub fn filter_is_gone(event: &NetEvent, snapshot: &WfpSnapshot) -> bool {
    match event.kind {
        NetEventKind::ClassifyDrop { filter_id, .. } => snapshot.filter_by_id(filter_id).is_none(),
        NetEventKind::CapabilityDrop { .. } | NetEventKind::Other(_) => false,
    }
}

/// Lo que tienen en común los descartes de un grupo de filtros que ya no existen, además del
/// programa y el destino: lo que decía de ellos su filtro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GoneFilters {
    pub layer_id: u16,
    pub direction: Direction,
}

/// Lo que tienen en común los descartes de un grupo: el mismo programa, el mismo usuario, el mismo
/// filtro y el mismo destino (y la misma clase, para que algo que importa nunca se esconda en un
/// grupo de ruido). El ruido no se agrupa por usuario ni por destino: un escaneo de puertos, que trae
/// un puerto local distinto en cada descarte, es un solo grupo y no llena la tabla (revisión de
/// seguridad del prompt 12).
///
/// Los filtros que ya no existen (caso G) cuentan como uno solo por capa y dirección: un
/// cortafuegos con sesiones dinámicas los crea de nuevo cada vez, y de ellos no queda nada que
/// explicar por separado.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DropKey {
    /// El `appId` en minúsculas (las rutas de Windows no distinguen mayúsculas).
    pub app_id: Option<String>,
    /// De quién es el programa, en lo que importa; `None` en el ruido y si no se sabe. Lo de un
    /// usuario no se cuenta con lo de otro: cada uno ve solo lo suyo (D19).
    pub user_sid: Option<String>,
    /// El `filterId` del filtro que descartó, si el evento lo trae y no es un grupo de filtros
    /// que ya no existen (`gone`).
    pub filter_id: Option<u64>,
    /// En un grupo de filtros que ya no existen, su capa y su dirección. Los filtros están en
    /// [`DropGroup::gone_filters`].
    pub gone: Option<GoneFilters>,
    /// Adónde iba, en lo que importa; vacío en el ruido.
    pub destination: Destination,
    pub class: EventClass,
}

impl DropKey {
    pub fn of(event: &NetEvent, class: EventClass) -> Self {
        Self {
            app_id: event
                .app_id
                .as_deref()
                .filter(|app| !app.is_empty())
                // Solo las ASCII: el kernel da siempre la misma forma para un programa, y la
                // minúscula Unicode juntaría el signo Kelvin con la `k`, que es otro programa
                // (auditoría de la fase 1, X-e45e7450ad).
                .map(str::to_ascii_lowercase),
            user_sid: event.user_sid.clone().filter(|_| class.is_relevant()),
            filter_id: event.filter_id(),
            gone: None,
            destination: if class.is_relevant() {
                Destination::of(event)
            } else {
                Destination::default()
            },
            class,
        }
    }

    /// La clave del grupo en el que se juntan los descartes de filtros que ya no existen. El
    /// ruido y las capacidades de la Store se quedan con la suya.
    fn of_gone(self, event: &NetEvent) -> Self {
        match event.kind {
            NetEventKind::ClassifyDrop {
                layer_id,
                direction,
                ..
            } if self.class.is_relevant() => Self {
                filter_id: None,
                gone: Some(GoneFilters {
                    layer_id,
                    direction,
                }),
                ..self
            },
            _ => self,
        }
    }
}

/// Descartes repetidos agrupados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropGroup {
    pub key: DropKey,
    /// Cuántos eventos hay en el grupo.
    pub count: u64,
    pub first_seen: UtcTime,
    pub last_seen: UtcTime,
    /// El evento más reciente del grupo, para explicarlo.
    pub latest: NetEvent,
    /// Los `filterId` distintos de un grupo de filtros que ya no existen ([`DropKey::gone`]), en
    /// el orden en que se vieron, hasta [`DropGroups::MAX_GONE_FILTERS`]. Vacío en los demás.
    pub gone_filters: Vec<u64>,
    /// Si hubo más filtros que ya no existen que los que caben en `gone_filters`.
    pub more_gone_filters: bool,
}

impl DropGroup {
    pub fn class(&self) -> EventClass {
        self.key.class
    }

    /// Lo que ocupa en [`DropGroups`], con su entrada del índice.
    pub fn bytes(&self) -> usize {
        group_bytes(&self.key, &self.latest)
    }

    /// Apunta el filtro de un descarte si el grupo es de filtros que ya no existen.
    fn note_gone_filter(&mut self, filter_id: Option<u64>) {
        let Some(filter_id) = filter_id.filter(|_| self.key.gone.is_some()) else {
            return;
        };
        if self.gone_filters.contains(&filter_id) {
            return;
        }
        if self.gone_filters.len() < DropGroups::MAX_GONE_FILTERS {
            self.gone_filters.push(filter_id);
        } else {
            self.more_gone_filters = true;
        }
    }
}

/// Qué pasó al añadir un evento a [`DropGroups`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grouped {
    /// Abrió un grupo nuevo (el índice en [`DropGroups::groups`]): es la primera vez.
    New(usize),
    /// Se sumó a un grupo que ya existía.
    Repeated(usize),
    /// Ruido que no cabía: la tabla estaba llena de grupos que importan, y el ruido nunca
    /// echa a uno de ellos. Solo se cuenta en [`DropGroups::dropped`].
    Dropped,
}

/// Los descartes agrupados por programa, usuario, filtro y destino (el ruido, sin usuario ni destino;
/// los filtros que ya no existen, juntos), en el orden en que apareció cada grupo. Tiene un tope de grupos y otro
/// de bytes: los eventos los escribe el sistema y otros programas o equipos pueden provocar muchos
/// distintos, así que la memoria no crece sin límite. Con la tabla llena, un grupo nuevo echa al
/// visto hace más tiempo, primero del ruido: lo último que pasó siempre se ve (revisión de
/// seguridad del prompt 12; el tope de bytes, de la auditoría de la fase 1).
#[derive(Debug, Clone)]
pub struct DropGroups {
    max_groups: usize,
    max_bytes: usize,
    groups: Vec<DropGroup>,
    /// El número de orden de cada grupo, a la par que `groups`. Crece siempre, así que está
    /// ordenado: la posición de un grupo se busca sin recorrerlos y echar uno no obliga a
    /// recalcular el índice de los demás (cada clave puede ser una ruta de decenas de KiB).
    order: Vec<u64>,
    /// El número de orden del grupo de cada clave.
    index: HashMap<DropKey, u64>,
    /// El número de orden del próximo grupo.
    next: u64,
    dropped: u64,
    /// Bytes que ocupan todos los grupos ([`group_bytes`]).
    bytes: usize,
    /// Los de los grupos que importan, que el ruido no puede echar.
    relevant_bytes: usize,
}

/// Con [`DropGroups::MAX_GROUPS`] y [`DropGroups::MAX_BYTES`].
impl Default for DropGroups {
    fn default() -> Self {
        Self::with_limits(Self::MAX_GROUPS, Self::MAX_BYTES)
    }
}

/// Los bytes de los textos de un evento.
fn event_text_bytes(event: &NetEvent) -> usize {
    [&event.app_id, &event.user_sid, &event.package_sid]
        .into_iter()
        .map(|t| t.as_ref().map_or(0, String::len))
        .fold(0, usize::saturating_add)
}

/// Lo que ocupa un grupo: el grupo, su clave en el índice, su número de orden y los textos de
/// las dos copias de la clave y del último evento (sin el sobrecoste del mapa, que no depende
/// de lo que llega de fuera). La lista de filtros que ya no existen se cobra llena desde el
/// principio: así no crece después de haber entrado.
fn group_bytes(key: &DropKey, latest: &NetEvent) -> usize {
    let key_text = [&key.app_id, &key.user_sid]
        .into_iter()
        .map(|t| t.as_ref().map_or(0, String::len))
        .fold(0, usize::saturating_add);
    let gone_filters = match key.gone {
        Some(_) => DropGroups::MAX_GONE_FILTERS * std::mem::size_of::<u64>(),
        None => 0,
    };
    std::mem::size_of::<DropGroup>()
        .saturating_add(std::mem::size_of::<(DropKey, u64)>())
        .saturating_add(std::mem::size_of::<u64>())
        .saturating_add(key_text.saturating_mul(2))
        .saturating_add(event_text_bytes(latest))
        .saturating_add(gone_filters)
}

impl DropGroups {
    /// Lo más que se guarda: el registro de WFP trae de 100 a 150 eventos, y esto da margen
    /// para una suscripción larga.
    pub const MAX_GROUPS: usize = 4096;

    /// Lo más que ocupan todos los grupos juntos, en bytes: sus claves (en la tabla y en el
    /// índice) y su último evento, con sus textos (auditoría de la fase 1, F-a1a1176ba8: un
    /// programa en una ruta de decenas de miles de caracteres que descarta hacia miles de
    /// destinos llenaba cientos de MiB sin pasar de [`Self::MAX_GROUPS`]).
    ///
    /// Por qué 16 MiB: un grupo normal, con una ruta de hasta `MAX_PATH` (260 caracteres) y
    /// sus SID, ocupa como mucho 1-2 KiB, así que la tabla llena de grupos normales cabe en
    /// unos 4-8 MiB. El registro de WFP trae de 100 a 150 eventos.
    pub const MAX_BYTES: usize = 16 * 1024 * 1024;

    /// Los filtros que ya no existen que recuerda cada grupo, para decir cuántos eran. Uno que
    /// los crea sin parar no llena la memoria: se siguen contando los descartes, y de los filtros
    /// se sabe que hubo más. El registro de WFP trae de 100 a 150 eventos en total.
    pub const MAX_GONE_FILTERS: usize = 64;

    pub fn new() -> Self {
        Self::default()
    }

    /// Con otros topes: de grupos, y de bytes entre todos.
    pub fn with_limits(max_groups: usize, max_bytes: usize) -> Self {
        Self {
            max_groups,
            max_bytes,
            groups: Vec::new(),
            order: Vec::new(),
            index: HashMap::new(),
            next: 0,
            dropped: 0,
            bytes: 0,
            relevant_bytes: 0,
        }
    }

    /// Clasifica un evento con una foto **posterior** a él y lo suma a su grupo.
    pub fn add(&mut self, event: NetEvent, snapshot: &WfpSnapshot) -> Grouped {
        let class = classify_event(&event, snapshot);
        let gone = filter_is_gone(&event, snapshot);
        self.add_classified(event, class, gone)
    }

    /// Suma un evento ya clasificado a su grupo. `gone`: se sabe que su filtro ya no existe
    /// ([`filter_is_gone`], con una foto posterior al evento); si no se sabe, `false`, y no se
    /// junta con los de otros filtros.
    pub fn add_classified(&mut self, event: NetEvent, class: EventClass, gone: bool) -> Grouped {
        let mut key = DropKey::of(&event, class);
        // Si el filtro ya tenía su grupo, de cuando existía, sus descartes siguen en él.
        if gone && !self.index.contains_key(&key) {
            key = key.of_gone(&event);
        }
        if let Some(i) = self.position(&key)
            && let Some(group) = self.groups.get_mut(i)
        {
            group.count = group.count.saturating_add(1);
            group.note_gone_filter(event.filter_id());
            group.first_seen = group.first_seen.min(event.time);
            if event.time >= group.last_seen {
                group.last_seen = event.time;
                // El evento nuevo es del mismo programa, filtro y destino: solo cambian la hora y
                // sus SID (en lo que importa, solo el del paquete). Si no cabe en los bytes, se queda el anterior, que explica lo
                // mismo (el evento sigue contado en el grupo).
                let old = event_text_bytes(&group.latest);
                let new = event_text_bytes(&event);
                let total = self.bytes.saturating_sub(old).saturating_add(new);
                if new <= old || total <= self.max_bytes {
                    if class.is_relevant() {
                        self.relevant_bytes =
                            self.relevant_bytes.saturating_sub(old).saturating_add(new);
                    }
                    self.bytes = total;
                    group.latest = event;
                }
            }
            return Grouped::Repeated(i);
        }
        let needed = group_bytes(&key, &event);
        // Lo que no puede salir para hacerle sitio: el ruido nunca echa a lo que importa.
        let fixed = if class.is_relevant() {
            0
        } else {
            self.relevant_bytes
        };
        if fixed.saturating_add(needed) > self.max_bytes {
            self.dropped = self.dropped.saturating_add(1);
            return Grouped::Dropped;
        }
        while self.groups.len() >= self.max_groups
            || self.bytes.saturating_add(needed) > self.max_bytes
        {
            match self.victim(class) {
                Some(victim) => self.evict(victim),
                None => {
                    self.dropped = self.dropped.saturating_add(1);
                    return Grouped::Dropped;
                }
            }
        }
        self.bytes = self.bytes.saturating_add(needed);
        if class.is_relevant() {
            self.relevant_bytes = self.relevant_bytes.saturating_add(needed);
        }
        let i = self.groups.len();
        self.index.insert(key.clone(), self.next);
        self.order.push(self.next);
        self.next = self.next.saturating_add(1);
        let filter_id = event.filter_id();
        let mut group = DropGroup {
            key,
            count: 1,
            first_seen: event.time,
            last_seen: event.time,
            latest: event,
            gone_filters: Vec::new(),
            more_gone_filters: false,
        };
        group.note_gone_filter(filter_id);
        self.groups.push(group);
        Grouped::New(i)
    }

    /// Si un descarte de esa clase se sumaría a un grupo que ya está, de un filtro que existía cuando se
    /// abrió: entonces no hace falta saber si sigue existiendo.
    pub fn contains(&self, event: &NetEvent, class: EventClass) -> bool {
        self.index.contains_key(&DropKey::of(event, class))
    }

    /// El número del grupo que está en `i` ([`Self::groups`]). No cambia ni se repite, aunque otros
    /// grupos salgan de la tabla.
    pub fn number(&self, i: usize) -> Option<u64> {
        self.order.get(i).copied()
    }

    /// El grupo con ese número, si sigue en la tabla.
    pub fn by_number(&self, number: u64) -> Option<&DropGroup> {
        self.groups.get(self.order.binary_search(&number).ok()?)
    }

    /// Olvida un grupo: si se repite, será uno nuevo. Sus eventos cuentan en [`Self::dropped`].
    pub fn forget(&mut self, number: u64) {
        if let Ok(i) = self.order.binary_search(&number) {
            self.evict(i);
        }
    }

    /// Todos los grupos, en el orden en que apareció cada uno.
    pub fn groups(&self) -> &[DropGroup] {
        &self.groups
    }

    /// Los grupos que importan.
    pub fn relevant(&self) -> impl Iterator<Item = &DropGroup> {
        self.groups.iter().filter(|g| g.class().is_relevant())
    }

    /// Los grupos de ruido.
    pub fn noise(&self) -> impl Iterator<Item = &DropGroup> {
        self.groups.iter().filter(|g| !g.class().is_relevant())
    }

    /// Eventos que ya no están en ningún grupo: los de los grupos que salieron de la tabla
    /// llena (de grupos o de bytes) y lo que no cupo.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// El grupo que sale para hacer sitio a uno nuevo de clase `incoming`: el de ruido visto
    /// hace más tiempo; si no hay ruido y lo nuevo importa, el que importa visto hace más
    /// tiempo. El ruido nunca echa a un grupo que importa.
    fn victim(&self, incoming: EventClass) -> Option<usize> {
        let oldest = |relevant: bool| {
            self.groups
                .iter()
                .enumerate()
                .filter(|(_, group)| group.class().is_relevant() == relevant)
                .min_by_key(|&(i, group)| (group.last_seen, i))
                .map(|(i, _)| i)
        };
        oldest(false).or_else(|| incoming.is_relevant().then(|| oldest(true)).flatten())
    }

    /// La posición del grupo de esa clave, si está.
    fn position(&self, key: &DropKey) -> Option<usize> {
        let id = self.index.get(key)?;
        self.order.binary_search(id).ok()
    }

    /// Saca el grupo `i` y cuenta sus eventos en [`Self::dropped`] (se conserva el orden de
    /// aparición de los demás).
    fn evict(&mut self, i: usize) {
        if i >= self.groups.len() || i >= self.order.len() {
            return;
        }
        let removed = self.groups.remove(i);
        self.order.remove(i);
        self.index.remove(&removed.key);
        self.dropped = self.dropped.saturating_add(removed.count);
        let bytes = group_bytes(&removed.key, &removed.latest);
        self.bytes = self.bytes.saturating_sub(bytes);
        if removed.class().is_relevant() {
            self.relevant_bytes = self.relevant_bytes.saturating_sub(bytes);
        }
    }
}

/// Clasifica y agrupa una lista de eventos (por ejemplo, los del registro de WFP) con una foto
/// **posterior** a ellos.
pub fn group_events(
    events: impl IntoIterator<Item = NetEvent>,
    snapshot: &WfpSnapshot,
) -> DropGroups {
    let mut groups = DropGroups::new();
    for event in events {
        groups.add(event, snapshot);
    }
    groups
}

#[cfg(test)]
mod tests;
