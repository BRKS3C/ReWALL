//! Eventos de red de WFP: el estado de su recogida, el registro circular y la suscripción en
//! tiempo real (`SKILLS.md`, "Eventos de red").
//!
//! - [`Engine::event_collection_status`] lee `FWPM_ENGINE_COLLECT_NET_EVENTS` y las palabras
//!   clave con `FwpmEngineGetOption0`. **No cambia nada.**
//! - [`Engine::set_event_collection`] enciende o apaga la recogida. Las palabras clave no se tocan
//!   nunca.
//! - [`Engine::net_events`] lee el registro (`FwpmNetEventEnum5`, por páginas): una foto del
//!   momento, de unos 100 a 150 eventos, que se vacía al reiniciar.
//! - [`Engine::subscribe`] y [`subscribe`] se suscriben con `FwpmNetEventSubscribe4`. El
//!   *callback* convierte cada evento al modelo y lo manda por un canal acotado en eventos y en
//!   bytes ([`MAX_QUEUED_BYTES`]), sin esperar al consumidor; lo que no cabe se cuenta en
//!   [`NetEventSubscription::lost`]. Cada programa y cada usuario tienen solo una parte del canal
//!   ([`APP_PART`], [`USER_PART`]): uno bloqueado sin parar no hace perder los de los demás. Los eventos se recogen con
//!   [`NetEventSubscription::recv_timeout`] o [`NetEventSubscription::try_recv`]. Soltar la
//!   suscripción llama a `FwpmNetEventUnsubscribe0`.
//!
//! Todo exige administrador (o ser uno de los servicios con permiso).

use std::collections::HashMap;
use std::ffi::c_void;
use std::hash::{BuildHasher as _, RandomState};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel,
};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rewall_model::{EventCollectionStatus, NetEvent};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0, FWPM_ENGINE_COLLECT_NET_EVENTS,
    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, FWPM_ENGINE_OPTION, FWPM_NET_EVENT_SUBSCRIPTION0,
    FWPM_NET_EVENT5, FwpmEngineGetOption0, FwpmEngineSetOption0, FwpmNetEventCreateEnumHandle0,
    FwpmNetEventDestroyEnumHandle0, FwpmNetEventEnum5, FwpmNetEventSubscribe4,
    FwpmNetEventUnsubscribe0,
};

use super::convert::{self, Budget};
use super::{Engine, EnumApi, FwpMemory, WfpError, check, full_budget};

/// Lo más que se copia de un evento que llega por la suscripción: 256 KiB. Un `appId` es una
/// ruta (32 767 caracteres como mucho, unos 96 KiB en UTF-8) y los SID son pequeños; un evento
/// que pase de aquí no se manda y cuenta en [`NetEventSubscription::lost`].
pub const MAX_EVENT_BYTES: usize = 256 * 1024;

/// Eventos que caben en el canal de [`subscribe`] por defecto si nadie los recoge. El registro
/// de WFP guarda de 100 a 150; esto da margen para ráfagas.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 4096;

/// Lo más que puede ocupar lo que espera en el canal sin recoger: 16 MiB. Un evento normal
/// ocupa unos cientos de bytes (4096 caben en menos de 2 MiB); el tope es para eventos con
/// rutas enormes, que controla quien elige dónde está su programa (revisión de seguridad del
/// prompt 12: sin él, 4096 eventos de hasta [`MAX_EVENT_BYTES`] llegaban a 1 GiB).
pub const MAX_QUEUED_BYTES: usize = 16 * 1024 * 1024;

/// Un programa de un usuario (su `appId` y su SID) no ocupa más de 1/4 del canal, ni en eventos ni
/// en bytes. Es de cada usuario: el mismo programa lo pueden ejecutar varios.
const APP_PART: usize = 4;

/// Un usuario (su SID), con todos sus programas, no más de la mitad: copiar un programa a otra
/// ruta no le da más sitio.
const USER_PART: usize = 2;

// SAFETY (la clausura `create`): `Engine::enumerate`, el único que la llama, pasa el handle de
// un motor abierto y una salida válida; sin plantilla se piden todos los eventos.
const NET_EVENTS: EnumApi<FWPM_NET_EVENT5> = EnumApi {
    create_call: "FwpmNetEventCreateEnumHandle0",
    next_call: "FwpmNetEventEnum5",
    create: |engine, handle| unsafe { FwpmNetEventCreateEnumHandle0(engine, None, handle) },
    next: FwpmNetEventEnum5,
    destroy: FwpmNetEventDestroyEnumHandle0,
};

impl Engine {
    /// Una opción del motor de tipo `FWP_UINT32`; `None` si WFP da otro tipo.
    fn option_u32(&self, option: FWPM_ENGINE_OPTION) -> Result<Option<u32>, WfpError> {
        let mut value: *mut FWP_VALUE0 = null_mut();
        // SAFETY: motor abierto y una salida válida; lo que reserva WFP lo libera `_memory`.
        let code = unsafe { FwpmEngineGetOption0(self.handle, option, &mut value) };
        let _memory = FwpMemory(value.cast());
        check("FwpmEngineGetOption0", code)?;
        // SAFETY: WFP devolvió un valor (o nulo) que vive hasta que se libere `_memory`. Se lee
        // el miembro de la unión que indica `type`.
        Ok(unsafe { value.as_ref() }
            .filter(|v| v.r#type == FWP_UINT32)
            .map(|v| unsafe { v.Anonymous.uint32 }))
    }

    /// Si WFP está recogiendo eventos de red y con qué palabras clave (requisito R09). Solo
    /// lee: ReWALL no cambia las palabras clave (decisión de `PLANS.md`).
    pub fn event_collection_status(&self) -> Result<EventCollectionStatus, WfpError> {
        Ok(EventCollectionStatus {
            collect_net_events: self.option_u32(FWPM_ENGINE_COLLECT_NET_EVENTS)?,
            keywords: self.option_u32(FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS)?,
        })
    }

    /// Enciende o apaga la recogida de eventos de red (`FWPM_ENGINE_COLLECT_NET_EVENTS`). Es de todo el
    /// PC y sigue así después de reiniciar. Exige administrador.
    pub fn set_event_collection(&self, on: bool) -> Result<(), WfpError> {
        let value = FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 {
                uint32: u32::from(on),
            },
        };
        // SAFETY: motor abierto y un valor del tipo que pide la opción, vivo durante la llamada; WFP lo
        // copia.
        let code =
            unsafe { FwpmEngineSetOption0(self.handle, FWPM_ENGINE_COLLECT_NET_EVENTS, &value) };
        check("FwpmEngineSetOption0", code)
    }

    /// Los eventos del registro circular de WFP, en el orden en que los da. Con la recogida
    /// apagada falla con `FWP_E_NET_EVENTS_DISABLED` ([`WfpError::is_net_events_disabled`]).
    pub fn net_events(&self) -> Result<Vec<NetEvent>, WfpError> {
        self.enumerate(&NET_EVENTS, convert::net_event, &mut full_budget())
    }

    /// Se suscribe a los eventos de red nuevos con este motor, que pasa a ser de la
    /// suscripción. Los eventos llegan por [`NetEventSubscription::receiver`]; en el canal
    /// caben `capacity` (al menos 1) sin recoger.
    pub fn subscribe(self, capacity: usize) -> Result<NetEventSubscription, WfpError> {
        let (sender, receiver) = sync_channel(capacity.max(1));
        let context = Box::into_raw(Box::new(Context::new(sender, capacity.max(1))));
        // Sin plantilla (todos los eventos), sin flags y sin clave de sesión.
        let template = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let mut handle = HANDLE::default();
        // SAFETY: motor abierto, plantilla y salida válidas. El contexto es un `Box<Context>`
        // que vive hasta que `FwpmNetEventUnsubscribe0` devuelve éxito en `Drop` (ver allí).
        let code = unsafe {
            FwpmNetEventSubscribe4(
                self.handle,
                &template,
                Some(on_net_event),
                Some(context.cast_const().cast::<c_void>()),
                &mut handle,
            )
        };
        if let Err(error) = check("FwpmNetEventSubscribe4", code) {
            // SAFETY: la suscripción no se creó, así que WFP no tiene el contexto y nunca
            // llamará al *callback* con él: se recupera el `Box` y se libera una vez.
            drop(unsafe { Box::from_raw(context) });
            return Err(error);
        }
        Ok(NetEventSubscription {
            engine: self,
            handle,
            context,
            receiver,
        })
    }
}

/// Abre el motor y se suscribe a los eventos de red ([`Engine::subscribe`]) con un canal de
/// [`DEFAULT_CHANNEL_CAPACITY`]. Exige administrador.
pub fn subscribe() -> Result<NetEventSubscription, WfpError> {
    Engine::open()?.subscribe(DEFAULT_CHANNEL_CAPACITY)
}

/// Lo que da una suscripción a los eventos de WFP al esperar uno.
#[derive(Debug)]
pub enum Next {
    Event(Box<NetEvent>),
    /// No llegó nada en ese tiempo.
    Timeout,
    /// La suscripción se cerró.
    Closed,
}

/// Una suscripción a los eventos de WFP, la de verdad ([`NetEventSubscription`]) o una falsa. Soltarla
/// la cancela.
pub trait EventSource {
    /// Espera un evento como mucho `timeout`.
    fn next(&mut self, timeout: Duration) -> Next;
    /// Eventos que no cupieron en la cola y se perdieron.
    fn lost(&self) -> u64;
}

impl EventSource for NetEventSubscription {
    fn next(&mut self, timeout: Duration) -> Next {
        match self.recv_timeout(timeout) {
            Ok(event) => Next::Event(Box::new(event)),
            Err(RecvTimeoutError::Timeout) => Next::Timeout,
            Err(RecvTimeoutError::Disconnected) => Next::Closed,
        }
    }

    fn lost(&self) -> u64 {
        self.lost()
    }
}

/// Lo que comparte el *callback* con la suscripción. Su único cerrojo (`shares`) solo se coge
/// para apuntar o descontar un evento, nunca mientras se espera a algo: el *callback* no depende
/// del consumidor, y `FwpmNetEventUnsubscribe0` (que espera al *callback* en curso) no puede
/// quedarse bloqueado por él.
struct Context {
    sender: SyncSender<NetEvent>,
    /// Eventos que no llegaron al canal: lleno (en eventos o en bytes, o la parte de su programa
    /// o usuario), demasiado grandes o un pánico al convertir.
    lost: AtomicU64,
    /// Bytes de los eventos que esperan en el canal ([`event_bytes`]); nunca pasa de
    /// [`MAX_QUEUED_BYTES`].
    queued: AtomicUsize,
    /// Los eventos que caben en el canal.
    capacity: usize,
    shares: Mutex<Shares>,
    /// Para no guardar en `shares` rutas de hasta 96 KiB.
    hasher: RandomState,
}

/// Lo que ocupa en el canal cada programa y cada usuario que tiene algo esperando.
#[derive(Default)]
struct Shares {
    apps: HashMap<u64, Share>,
    users: HashMap<u64, Share>,
}

#[derive(Default, Clone, Copy)]
struct Share {
    events: usize,
    bytes: usize,
}

/// ¿Cabe otro evento de `bytes` en la parte `1/part` de quien es `key`?
fn fits(
    shares: &HashMap<u64, Share>,
    key: Option<u64>,
    bytes: usize,
    capacity: usize,
    part: usize,
) -> bool {
    let Some(key) = key else {
        return true;
    };
    let used = shares.get(&key).copied().unwrap_or_default();
    used.events < (capacity / part).max(1) && used.bytes + bytes <= MAX_QUEUED_BYTES / part
}

fn add(shares: &mut HashMap<u64, Share>, key: Option<u64>, bytes: usize) {
    if let Some(key) = key {
        let used = shares.entry(key).or_default();
        used.events += 1;
        used.bytes += bytes;
    }
}

/// Descuenta un evento; quien no tiene nada esperando no ocupa memoria.
fn subtract(shares: &mut HashMap<u64, Share>, key: Option<u64>, bytes: usize) {
    if let Some(key) = key
        && let Some(used) = shares.get_mut(&key)
    {
        used.events = used.events.saturating_sub(1);
        used.bytes = used.bytes.saturating_sub(bytes);
        if used.events == 0 {
            shares.remove(&key);
        }
    }
}

/// De quién es un evento en las cuentas de la cola: su programa, su usuario y sus bytes.
#[derive(Clone, Copy)]
struct Slot {
    app: Option<u64>,
    user: Option<u64>,
    bytes: usize,
}

impl Context {
    fn new(sender: SyncSender<NetEvent>, capacity: usize) -> Self {
        Self {
            sender,
            lost: AtomicU64::new(0),
            queued: AtomicUsize::new(0),
            capacity,
            shares: Mutex::default(),
            hasher: RandomState::new(),
        }
    }

    fn slot(&self, event: &NetEvent) -> Slot {
        let user = event.user_sid.as_ref();
        let app = event.app_id.as_ref();
        Slot {
            app: app.map(|app| self.hasher.hash_one((user, app))),
            user: user.map(|user| self.hasher.hash_one(user)),
            bytes: event_bytes(event),
        }
    }

    fn shares(&self) -> MutexGuard<'_, Shares> {
        self.shares.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Aparta sitio en la cola; `false` si pasaría de [`MAX_QUEUED_BYTES`] o de la parte de su
    /// programa o su usuario.
    fn reserve(&self, slot: Slot) -> bool {
        let mut shares = self.shares();
        if !fits(&shares.apps, slot.app, slot.bytes, self.capacity, APP_PART)
            || !fits(
                &shares.users,
                slot.user,
                slot.bytes,
                self.capacity,
                USER_PART,
            )
        {
            return false;
        }
        let total = self
            .queued
            .try_update(Ordering::AcqRel, Ordering::Acquire, |queued| {
                queued
                    .checked_add(slot.bytes)
                    .filter(|&total| total <= MAX_QUEUED_BYTES)
            });
        if total.is_ok() {
            add(&mut shares.apps, slot.app, slot.bytes);
            add(&mut shares.users, slot.user, slot.bytes);
        }
        total.is_ok()
    }

    /// Devuelve el sitio de un evento que ya no espera en el canal.
    fn release(&self, slot: Slot) {
        let mut shares = self.shares();
        subtract(&mut shares.apps, slot.app, slot.bytes);
        subtract(&mut shares.users, slot.user, slot.bytes);
        self.queued.fetch_sub(slot.bytes, Ordering::AcqRel);
    }

    /// Un evento que se acaba de sacar del canal: deja de contar.
    fn take(&self, event: NetEvent) -> NetEvent {
        self.release(self.slot(&event));
        event
    }
}

/// Lo que ocupa un evento en memoria: la estructura y sus textos. Es la misma cuenta al
/// apartarlo y al devolverlo, porque el evento no cambia entre medias.
fn event_bytes(event: &NetEvent) -> usize {
    [&event.app_id, &event.user_sid, &event.package_sid]
        .into_iter()
        .map(|text| text.as_ref().map_or(0, String::len))
        .fold(size_of::<NetEvent>(), usize::saturating_add)
}

/// Una suscripción activa a los eventos de red. Al soltarla se cancela
/// (`FwpmNetEventUnsubscribe0`), se libera su contexto y se cierra su motor.
pub struct NetEventSubscription {
    engine: Engine,
    handle: HANDLE,
    /// El `Box<Context>` que recibe el *callback*: es de la suscripción y se libera en `Drop`.
    context: *mut Context,
    /// Privado: cada evento se saca con [`Self::recv_timeout`] o [`Self::try_recv`], que
    /// devuelven sus bytes a la cola.
    receiver: Receiver<NetEvent>,
}

impl NetEventSubscription {
    fn context(&self) -> &Context {
        // SAFETY: el contexto vive mientras viva la suscripción (solo se libera en `Drop`), y
        // solo se usa a través de `&`.
        unsafe { &*self.context }
    }

    /// El siguiente evento, ya convertido, en el orden en que los da WFP; espera como mucho
    /// `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<NetEvent, RecvTimeoutError> {
        let event = self.receiver.recv_timeout(timeout)?;
        Ok(self.context().take(event))
    }

    /// El siguiente evento, si ya hay alguno, sin esperar.
    pub fn try_recv(&self) -> Result<NetEvent, TryRecvError> {
        let event = self.receiver.try_recv()?;
        Ok(self.context().take(event))
    }

    /// Eventos que se perdieron hasta ahora: el canal estaba lleno (en eventos o en
    /// [`MAX_QUEUED_BYTES`]), pasaban de [`MAX_EVENT_BYTES`] o su conversión falló.
    pub fn lost(&self) -> u64 {
        self.context().lost.load(Ordering::Relaxed)
    }
}

impl Drop for NetEventSubscription {
    fn drop(&mut self) {
        // SAFETY: el handle lo devolvió `FwpmNetEventSubscribe4` con este motor, que sigue
        // abierto (el campo `engine` se suelta después de este cuerpo). Aquí no se tiene ningún
        // cerrojo, así que esperar al *callback* en curso no puede bloquearse.
        let code = unsafe { FwpmNetEventUnsubscribe0(self.engine.handle, self.handle) };
        if code == 0 {
            // SAFETY: según la documentación de `FwpmNetEventUnsubscribe0`, si el *callback* se
            // está ejecutando, la función no vuelve hasta que acabe, y tras cancelar la
            // suscripción no hay más llamadas. Nadie más usa el contexto: el `Box` se recupera
            // y se libera una sola vez.
            drop(unsafe { Box::from_raw(self.context) });
        }
        // Si falló, el contexto se deja sin liberar a propósito: WFP aún podría llamar al
        // *callback* con él. Es una fuga pequeña y acotada a cambio de no usar memoria ya
        // liberada; cerrar el motor cancela la suscripción igualmente.
    }
}

/// El *callback* de `FwpmNetEventSubscribe4`. Se ejecuta en un hilo de WFP: convierte el
/// evento y lo manda sin esperar. Ningún pánico sale de aquí (cruzaría la frontera de FFI y
/// abortaría el proceso): si la conversión entra en pánico, el evento se cuenta como perdido.
///
/// # Safety
/// `context` es el `Box<Context>` que pasó [`Engine::subscribe`], vivo mientras dure la
/// suscripción; `event` es nulo o un evento válido durante la llamada (contrato de WFP).
unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT5) {
    // SAFETY: lo garantiza quien llama (ver arriba); solo se lee a través de `&`.
    let Some(context) = (unsafe { context.cast_const().cast::<Context>().as_ref() }) else {
        return;
    };
    deliver(context, || {
        // SAFETY: lo garantiza quien llama: `event` es nulo o vale durante esta llamada, y la
        // conversión copia lo que necesita.
        let event = unsafe { event.as_ref() }?;
        unsafe { convert::net_event(event, &mut Budget::new(MAX_EVENT_BYTES)) }.ok()
    });
}

/// Convierte un evento con `convert` y lo manda por el canal sin esperar. Un pánico de
/// `convert` se queda aquí. Si el evento no llega al canal (nulo, demasiado grande, pánico o
/// canal lleno en eventos o en bytes), cuenta en `lost`.
fn deliver(context: &Context, convert: impl FnOnce() -> Option<NetEvent>) {
    let delivered = match catch_unwind(AssertUnwindSafe(convert)) {
        Ok(Some(event)) => {
            let slot = context.slot(&event);
            if !context.reserve(slot) {
                false
            } else {
                match context.sender.try_send(event) {
                    Ok(()) => true,
                    // Si ya nadie escucha, la suscripción se está cerrando: no se pierde nada
                    // que importe.
                    Err(TrySendError::Disconnected(_)) => {
                        context.release(slot);
                        true
                    }
                    Err(TrySendError::Full(_)) => {
                        context.release(slot);
                        false
                    }
                }
            }
        }
        Ok(None) | Err(_) => false,
    };
    if !delivered {
        context.lost.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::ptr::null;

    use rewall_model::{NetEventKind, UtcTime};

    use super::*;

    fn context(capacity: usize) -> (Context, Receiver<NetEvent>) {
        let (sender, receiver) = sync_channel(capacity);
        (Context::new(sender, capacity), receiver)
    }

    fn event(seconds: i64) -> NetEvent {
        NetEvent {
            time: UtcTime::from_unix_seconds(seconds),
            kind: NetEventKind::Other(1),
            ip_protocol: None,
            local_addr: None,
            remote_addr: None,
            local_port: None,
            remote_port: None,
            app_id: None,
            user_sid: None,
            package_sid: None,
        }
    }

    /// El *callback* nunca espera: con el canal lleno, el evento se cuenta como perdido y los
    /// que ya estaban siguen ahí, en orden.
    #[test]
    fn con_el_canal_lleno_el_evento_se_pierde_y_se_cuenta() {
        let (context, receiver) = context(2);
        for seconds in 1..=3 {
            deliver(&context, || Some(event(seconds)));
        }
        assert_eq!(context.lost.load(Ordering::Relaxed), 1);
        let got: Vec<_> = receiver.try_iter().map(|e| e.time.unix_seconds()).collect();
        assert_eq!(got, [1, 2]);
    }

    /// Un pánico al convertir no sale del *callback* (abortaría el proceso al cruzar la
    /// frontera de FFI): el evento se cuenta como perdido y los siguientes llegan.
    #[test]
    fn un_panico_al_convertir_no_sale_del_callback() {
        let (context, receiver) = context(4);
        deliver(&context, || panic!("conversión rota a propósito"));
        deliver(&context, || None);
        deliver(&context, || Some(event(7)));
        assert_eq!(context.lost.load(Ordering::Relaxed), 2);
        assert_eq!(receiver.try_recv().map(|e| e.time.unix_seconds()), Ok(7));
    }

    /// Revisión de seguridad del prompt 12: la cola tiene un tope de bytes, no solo de eventos.
    /// Un programa de otra cuenta (P1) con una ruta muy larga, bloqueado una y otra vez mientras
    /// el consumidor está parado, no puede llenar 4096 huecos de hasta 256 KiB (1 GiB): lo que
    /// espera en el canal no pasa de 16 MiB, y lo que no cabe se cuenta como perdido.
    #[test]
    fn lo_que_espera_en_la_cola_tiene_un_tope_de_bytes() {
        let (context, receiver) = context(DEFAULT_CHANNEL_CAPACITY);
        // Un `appId` de unos 96 KiB, lo más que da una ruta de 32 767 caracteres en UTF-8.
        let long_path = "\\device\\harddiskvolume3\\".to_owned() + &"\u{4E00}".repeat(32_000);
        let big = |seconds| NetEvent {
            app_id: Some(long_path.clone()),
            ..event(seconds)
        };
        for seconds in 0..1000 {
            deliver(&context, || Some(big(seconds)));
        }
        let queued: Vec<NetEvent> = receiver.try_iter().collect();
        let bytes: usize = queued
            .iter()
            .map(|e| size_of::<NetEvent>() + e.app_id.as_ref().map_or(0, String::len))
            .sum();
        assert!(
            bytes <= 16 * 1024 * 1024,
            "en la cola esperan {} eventos y {bytes} bytes",
            queued.len()
        );
        assert!(!queued.is_empty(), "algo tiene que caber");
        assert_eq!(
            context.lost.load(Ordering::Relaxed),
            1000 - queued.len() as u64
        );
        // Al recoger lo que espera, sus bytes dejan de contar y vuelve a haber sitio.
        assert_eq!(context.queued.load(Ordering::Relaxed), bytes);
        for event in queued {
            context.take(event);
        }
        assert_eq!(context.queued.load(Ordering::Relaxed), 0);
        deliver(&context, || Some(big(2000)));
        assert_eq!(receiver.try_recv().map(|e| e.time.unix_seconds()), Ok(2000));
    }

    /// Un descarte de ese programa y ese usuario.
    fn from(app: &str, user: &str, seconds: i64) -> NetEvent {
        NetEvent {
            app_id: Some(app.to_owned()),
            user_sid: Some(user.to_owned()),
            ..event(seconds)
        }
    }

    /// Los segundos de lo que espera en el canal.
    fn waiting(context: &Context, receiver: &Receiver<NetEvent>) -> Vec<i64> {
        receiver
            .try_iter()
            .map(|e| context.take(e).time.unix_seconds())
            .collect()
    }

    /// F-3ba5e5c04c: un programa bloqueado sin parar no llena la cola de los demás, ni los de
    /// otros usuarios ni los otros suyos.
    #[test]
    fn un_programa_solo_no_llena_la_cola_de_los_demas() {
        let (context, receiver) = context(16);
        for seconds in 0..100 {
            deliver(&context, || {
                Some(from(r"\ruidoso.exe", "S-1-5-21-1", seconds))
            });
        }
        deliver(&context, || Some(from(r"\otro.exe", "S-1-5-21-1", 200)));
        deliver(&context, || Some(from(r"\ajeno.exe", "S-1-5-21-2", 201)));
        let got = waiting(&context, &receiver);
        assert!(got.contains(&200) && got.contains(&201), "{got:?}");
        assert!(got.contains(&0), "lo suyo también llega: {got:?}");
        assert_eq!(context.lost.load(Ordering::Relaxed), 102 - got.len() as u64);
        // Al recoger lo que esperaba, vuelve a tener sitio.
        deliver(&context, || Some(from(r"\ruidoso.exe", "S-1-5-21-1", 300)));
        assert_eq!(waiting(&context, &receiver), [300]);
    }

    /// Revisión de la rama: el mismo programa (el de Windows, por ejemplo) lo ejecutan varios usuarios,
    /// y uno no gasta con él la parte de los demás.
    #[test]
    fn un_usuario_no_gasta_la_parte_de_otro_en_un_programa_comun() {
        let (context, receiver) = context(16);
        for seconds in 0..100 {
            deliver(&context, || {
                Some(from(r"\\curl.exe", "S-1-5-21-1", seconds))
            });
        }
        deliver(&context, || Some(from(r"\\curl.exe", "S-1-5-21-2", 200)));
        assert!(waiting(&context, &receiver).contains(&200));
    }

    /// F-3ba5e5c04c: tampoco un usuario con muchas copias de su programa, cada una con su ruta.
    #[test]
    fn un_usuario_con_muchos_programas_no_llena_la_cola() {
        let (context, receiver) = context(16);
        for seconds in 0..100 {
            let app = format!(r"\copia{seconds}.exe");
            deliver(&context, || Some(from(&app, "S-1-5-21-1", seconds)));
        }
        deliver(&context, || Some(from(r"\ajeno.exe", "S-1-5-18", 200)));
        assert!(waiting(&context, &receiver).contains(&200));
    }

    /// F-3ba5e5c04c: el tope de bytes tampoco lo agota uno solo con una ruta muy larga.
    #[test]
    fn un_programa_solo_no_agota_los_bytes_de_la_cola() {
        let (context, receiver) = context(DEFAULT_CHANNEL_CAPACITY);
        let long = "\\".to_owned() + &"\u{4E00}".repeat(32_000);
        for seconds in 0..1000 {
            deliver(&context, || Some(from(&long, "S-1-5-21-1", seconds)));
        }
        // Con una ruta igual de larga: que no quepa por casualidad en el hueco que quede.
        let other = long.replace('\u{4E00}', "\u{4E8C}");
        deliver(&context, || Some(from(&other, "S-1-5-21-2", 2000)));
        assert!(waiting(&context, &receiver).contains(&2000));
    }

    /// Si ya nadie escucha (la suscripción se está cerrando), no es una pérdida.
    #[test]
    fn sin_receptor_no_cuenta_como_perdido() {
        let (context, receiver) = context(1);
        drop(receiver);
        deliver(&context, || Some(event(1)));
        assert_eq!(context.lost.load(Ordering::Relaxed), 0);
    }

    /// El *callback* de verdad, con un contexto o un evento nulos: no hace nada raro.
    #[test]
    fn el_callback_aguanta_punteros_nulos() {
        let (context, receiver) = context(1);
        let pointer = std::ptr::from_ref(&context).cast_mut().cast::<c_void>();
        // SAFETY: contexto nulo: el *callback* vuelve sin leer nada.
        unsafe { on_net_event(null_mut(), null()) };
        // SAFETY: un `Context` vivo y un evento nulo, que se cuenta como perdido.
        unsafe { on_net_event(pointer, null()) };
        assert_eq!(context.lost.load(Ordering::Relaxed), 1);
        assert!(receiver.try_recv().is_err());
    }
}
