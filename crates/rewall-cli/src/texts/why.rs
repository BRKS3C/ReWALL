//! Lo que `rewall why` añade al diagnóstico: la búsqueda del programa, las notas, y los descartes de
//! `--last` y `--watch`.

use rewall_diag::NoiseReason;
use rewall_model::{Lang, UtcTime, tr};

use crate::resolve::{NotFoundReason, Origin};

// --- El programa --------------------------------------------------------------------------------

impl Origin {
    /// "del PATH", "de las reglas de WFP"…
    fn of(self, lang: Lang) -> &'static str {
        match self {
            Self::Given => lang.pick("de la ruta indicada", "from the given path"),
            Self::Path => lang.pick("del PATH", "from the PATH"),
            Self::AppPaths => lang.pick("de App Paths", "from App Paths"),
            Self::Rules => lang.pick("de las reglas de WFP", "from the WFP rules"),
            Self::RecentDrops => lang.pick("de los descartes recientes", "from the recent drops"),
            Self::History => lang.pick("del historial del servicio", "from the service history"),
        }
    }

    /// "el PATH", "las reglas de WFP"…
    fn name(self, lang: Lang) -> &'static str {
        match self {
            Self::Given => lang.pick("la ruta indicada", "the given path"),
            Self::Path => lang.pick("el PATH", "the PATH"),
            Self::AppPaths => "App Paths",
            Self::Rules => lang.pick("las reglas de WFP", "the WFP rules"),
            Self::RecentDrops => lang.pick("los descartes recientes", "the recent drops"),
            Self::History => lang.pick("el historial del servicio", "the service history"),
        }
    }

    /// "en el PATH", "en las reglas de WFP"…
    fn place(self, lang: Lang) -> &'static str {
        match self {
            Self::Given => lang.pick("en la ruta indicada", "at the given path"),
            Self::Path => lang.pick("en el PATH", "in the PATH"),
            Self::AppPaths => lang.pick("en App Paths", "in App Paths"),
            Self::Rules => lang.pick("en las reglas de WFP", "in the WFP rules"),
            Self::RecentDrops => lang.pick("en los descartes recientes", "in the recent drops"),
            Self::History => lang.pick("en el historial del servicio", "in the service history"),
        }
    }
}

/// "en las reglas de WFP y en los descartes recientes".
pub(crate) fn places(lang: Lang, origins: &[Origin]) -> String {
    let places: Vec<String> = origins.iter().map(|o| o.place(lang).to_owned()).collect();
    lang.join(&places)
}

/// La cabecera de la lista de programas que se llaman igual.
pub(crate) fn several_programs(lang: Lang, name: &str) -> String {
    tr!(
        lang,
        "rewall: hay varios programas que se llaman {name}:",
        "rewall: there are several programs called {name}:"
    )
}

pub(crate) fn more_programs(lang: Lang, more: usize) -> String {
    tr!(
        lang,
        "... y {more} más con el mismo nombre",
        "... and {more} more with the same name"
    )
}

pub(crate) fn choose_one(lang: Lang) -> &'static str {
    lang.pick(
        "Elige uno con su ruta, por ejemplo:",
        "Choose one by its path, for example:",
    )
}

pub(crate) fn not_found(lang: Lang, name: &str) -> String {
    tr!(
        lang,
        "no se encontró ningún programa que se llame {name}: no está en el PATH ni en App Paths, ni \
         en las reglas de WFP ni en los descartes recientes. Pasa su ruta: rewall why \
         \"C:\\ruta\\{name}\"",
        "no program called {name} was found: it is not in the PATH or in App Paths, nor in the WFP \
         rules or in the recent drops. Give its path: rewall why \"C:\\path\\{name}\""
    )
}

pub(crate) fn missing_path(lang: Lang, path: &str) -> String {
    tr!(
        lang,
        "«{path}» no existe en este PC (o es una ruta de red, que ReWALL no consulta)",
        "“{path}” does not exist on this PC (or it is a network path, which ReWALL does not look \
         up)"
    )
}

/// `name`: con `U+FFFD` donde no era Unicode, solo para enseñarlo.
pub(crate) fn not_unicode(lang: Lang, name: &str) -> String {
    tr!(
        lang,
        "«{name}» no es texto Unicode válido y no se puede buscar sin confundirlo con otro \
         archivo: pasa su ruta corta (8.3) o cambia su nombre",
        "“{name}” is not valid Unicode text and cannot be looked up without mistaking it for \
         another file: give its short (8.3) path or rename it"
    )
}

/// Por qué `--last`, `--watch` y `log` no pueden buscar ese programa.
pub(crate) fn no_filter(lang: Lang, arg: &str, reason: NotFoundReason) -> String {
    match reason {
        NotFoundReason::NotUnicode => not_unicode(lang, arg),
        NotFoundReason::Nowhere | NotFoundReason::MissingPath => missing_path_for_drops(lang, arg),
    }
}

/// Lo mismo, con `--last` y `--watch`.
pub(crate) fn missing_path_for_drops(lang: Lang, path: &str) -> String {
    tr!(
        lang,
        "«{path}» no existe en este PC: pasa su nombre (por ejemplo, java.exe) para ver los \
         descartes de cualquier programa que se llame así",
        "“{path}” does not exist on this PC: give its name (for example, java.exe) to see the drops \
         of any program with that name"
    )
}

pub(crate) fn nt_path_hint(lang: Lang) -> &'static str {
    lang.pick(
        "Con --state también puedes pasar la ruta NT que sale en la copia \
         (\\device\\harddiskvolume2\\...).",
        "With --state you can also give the NT path shown in the copy \
         (\\device\\harddiskvolume2\\...).",
    )
}

// --- Las notas de why <programa> ----------------------------------------------------------------

pub(crate) fn copy_path_note(lang: Lang, in_copy: &str, local: &str) -> String {
    tr!(
        lang,
        "En la copia, este programa está en {in_copy}, y en este PC en {local}: se usa la ruta de \
         la copia, que es la que comparan sus reglas.",
        "In the copy this program is at {in_copy}, and on this PC at {local}: the path in the copy \
         is used, because it is the one its rules compare."
    )
}

pub(crate) fn chosen_by_name_note(lang: Lang, origins: &[Origin]) -> String {
    let from: Vec<String> = origins.iter().map(|o| o.name(lang).to_owned()).collect();
    let from = lang.join(&from);
    tr!(
        lang,
        "Se eligió por su nombre entre {from}, no en el PATH ni en App Paths: comprueba que la ruta \
         es la del programa que buscas antes de darle paso.",
        "It was chosen by its name from {from}, not from the PATH or App Paths: check that the path \
         is the one of the program you are looking for before letting it through."
    )
}

/// `listed`: las entradas que no se pudieron comprobar. `more`: cuántas hay además.
pub(crate) fn unchecked_note(lang: Lang, exe: &str, listed: &[&str], more: usize) -> String {
    let mut listed = listed.join("; ");
    if more > 0 {
        listed.push_str(&tr!(lang, " y {more} más", " and {more} more"));
    }
    tr!(
        lang,
        "No se ha podido comprobar si existe {listed}. Windows lo busca ahí, así que puede \
         ejecutar ese {exe} y no el que se explica aquí. Para explicarlo, pasa su ruta.",
        "Could not check whether {listed} exists. Windows looks there, so it may run that {exe} \
         and not the one explained here. To explain it, give its path."
    )
}

/// `listed`: los otros que se citan. `more`: cuántos hay además.
pub(crate) fn same_name_note(
    lang: Lang,
    exe: &str,
    origin: Option<Origin>,
    listed: &[String],
    more: usize,
) -> String {
    let from = origin.unwrap_or(Origin::Given).of(lang);
    let mut listed = listed.join("; ");
    if more > 0 {
        listed.push_str(&tr!(lang, " y {more} más", " and {more} more"));
    }
    tr!(
        lang,
        "Este es el {exe} {from}. Hay otros con el mismo nombre: {listed}. Para explicar uno de \
         ellos, pasa su ruta: rewall why \"<ruta>\".",
        "This is the {exe} {from}. There are others with the same name: {listed}. To explain one of \
         them, give its path: rewall why \"<path>\"."
    )
}

/// En lugar de una orden para copiar, cuando la ruta lleva algo que la consola evaluaría.
pub(crate) fn not_copyable(lang: Lang) -> &'static str {
    lang.pick(
        "No se ofrece la orden para copiar: alguna ruta o nombre tiene caracteres que la consola \
         interpretaría. No la pegues tal cual en una orden.",
        "No command to copy is offered: a path or name has characters that the console would \
         interpret. Do not paste it as is into a command.",
    )
}

/// El hueco de una orden sugerida en el que no se puede poner el programa.
pub(crate) fn program_placeholder(lang: Lang) -> &'static str {
    lang.pick("<programa>", "<program>")
}

/// `program`: como lo escribió el usuario.
pub(crate) fn recent_drops_note(lang: Lang, recent: usize, program: &str) -> String {
    match recent {
        1 => tr!(
            lang,
            "En el registro de WFP hay 1 descarte reciente de este programa: rewall why --last \
             {program} lo explica con el filtro que lo bloqueó de verdad.",
            "The WFP log has 1 recent drop from this program: rewall why --last {program} explains \
             it with the filter that actually blocked it."
        ),
        _ => tr!(
            lang,
            "En el registro de WFP hay {recent} descartes recientes de este programa: rewall why \
             --last {program} los explica con el filtro que lo bloqueó de verdad.",
            "The WFP log has {recent} recent drops from this program: rewall why --last {program} \
             explains them with the filter that actually blocked them."
        ),
    }
}

pub(crate) fn copy_note(lang: Lang, file: &str) -> String {
    tr!(
        lang,
        "Se ha analizado una copia del estado de WFP («{file}»), no el de este PC. Quién es el \
         dueño de cada filtro y si sigue instalado se ha comprobado en este PC: si la copia es de \
         otro equipo, puede no coincidir.",
        "A copy of the WFP state (“{file}”) was analyzed, not the state of this PC. Who owns each \
         filter and whether it is still installed was checked on this PC: if the copy is from \
         another computer, it may not match."
    )
}

// --- Los descartes ------------------------------------------------------------------------------

/// "1 descarte" / "3 descartes".
pub(crate) fn drops(lang: Lang, n: u64) -> String {
    match n {
        1 => lang.pick("1 descarte", "1 drop").to_owned(),
        _ => tr!(lang, "{n} descartes", "{n} drops"),
    }
}

/// "el 2026-12-20 10:00:01 UTC" o "del … al …".
pub(crate) fn when(lang: Lang, first: UtcTime, last: UtcTime) -> String {
    if first == last {
        tr!(lang, "el {last}", "on {last}")
    } else {
        tr!(lang, "del {first} al {last}", "from {first} to {last}")
    }
}

/// Los filtros que ya no existen que junta un grupo. En JSON, tal cual.
#[derive(Clone, Copy, serde::Serialize)]
pub(crate) struct GoneCount {
    pub(crate) count: usize,
    /// Hubo más, que no se contaron.
    pub(crate) more: bool,
}

/// "de 3 filtros que ya no existen", siempre de varios.
fn from_gone_filters(lang: Lang, gone: GoneCount) -> String {
    let n = gone.count;
    if gone.more {
        tr!(
            lang,
            "de más de {n} filtros que ya no existen",
            "from more than {n} filters that no longer exist"
        )
    } else {
        tr!(
            lang,
            "de {n} filtros que ya no existen",
            "from {n} filters that no longer exist"
        )
    }
}

/// La nota de un grupo que junta los `drops` descartes de varios filtros que ya no existen.
pub(crate) fn gone_filters_note(lang: Lang, drops: u64, gone: GoneCount) -> String {
    let from = from_gone_filters(lang, gone);
    tr!(
        lang,
        "Estos {drops} descartes son {from}: aquí se explica el último.",
        "These {drops} drops are {from}: the latest one is explained here."
    )
}

/// " de java", detrás de "descartes"; vacío si no se pidió un programa.
fn of_program(lang: Lang, program: Option<&str>) -> String {
    program.map_or_else(String::new, |p| tr!(lang, " de {p}", " from {p}"))
}

/// "2 descartes de java que importan y 3 descartes de ruido".
fn relevant_and_noise(lang: Lang, relevant: u64, program: Option<&str>, noise: u64) -> String {
    let who = of_program(lang, program);
    let relevant = match relevant {
        1 => tr!(
            lang,
            "1 descarte{who} que importa",
            "1 drop{who} that matters"
        ),
        n => tr!(
            lang,
            "{n} descartes{who} que importan",
            "{n} drops{who} that matter"
        ),
    };
    let noise = noise_drops(lang, noise);
    lang.join(&[relevant, noise])
}

/// "3 descartes de ruido".
fn noise_drops(lang: Lang, n: u64) -> String {
    match n {
        1 => lang.pick("1 descarte de ruido", "1 noise drop").to_owned(),
        _ => tr!(lang, "{n} descartes de ruido", "{n} noise drops"),
    }
}

/// Por qué un descarte es ruido.
fn noise_reason(lang: Lang, reason: NoiseReason) -> &'static str {
    match reason {
        NoiseReason::NotADrop => lang.pick("no es un descarte", "not a drop"),
        NoiseReason::PortScan => lang.pick(
            "escaneo de puertos (Windows descarta lo que llega a puertos cerrados)",
            "port scan (Windows drops what arrives at closed ports)",
        ),
        NoiseReason::LocalDiscovery => lang.pick(
            "descubrimiento de la red local (SSDP, mDNS, LLMNR, NetBIOS, WS-Discovery, multicast y \
             broadcast)",
            "local network discovery (SSDP, mDNS, LLMNR, NetBIOS, WS-Discovery, multicast and \
             broadcast)",
        ),
        NoiseReason::InboundWithoutApp => {
            lang.pick("de entrada y sin programa", "inbound and without a program")
        }
        NoiseReason::WithoutApp => lang.pick("sin programa", "without a program"),
        NoiseReason::OtherLayer => lang.pick(
            "en una capa que no decide conexiones",
            "in a layer that does not decide connections",
        ),
    }
}

/// Lo mismo, sin lo que va entre paréntesis.
pub(crate) fn short_noise_reason(lang: Lang, reason: NoiseReason) -> &'static str {
    let text = noise_reason(lang, reason);
    text.split(" (").next().unwrap_or(text)
}

/// Un grupo de ruido, para su línea.
pub(crate) struct NoiseGroup<'a> {
    pub(crate) count: u64,
    /// `None` si importa: no se debería pintar como ruido.
    pub(crate) reason: Option<NoiseReason>,
    pub(crate) exe: Option<&'a str>,
    /// El filtro y su nombre, si sigue en la foto.
    pub(crate) filter: Option<(u64, Option<&'a str>)>,
    pub(crate) first: UtcTime,
    pub(crate) last: UtcTime,
}

/// "2 × de entrada y sin programa, filtro «x» (id 7), el …".
pub(crate) fn noise_line(lang: Lang, group: &NoiseGroup<'_>) -> String {
    let count = group.count;
    let reason = group.reason.map_or_else(
        || lang.pick("importa", "matters"),
        |r| noise_reason(lang, r),
    );
    let mut text = format!("{count} × {reason}");
    if let Some(exe) = group.exe {
        text.push_str(&format!(", {exe}"));
    }
    match group.filter {
        Some((id, Some(name))) => text.push_str(&tr!(
            lang,
            ", filtro «{name}» (id {id})",
            ", filter “{name}” (id {id})"
        )),
        Some((id, None)) => text.push_str(&tr!(lang, ", filtro {id}", ", filter {id}")),
        None => {}
    }
    let when = when(lang, group.first, group.last);
    format!("{text}, {when}.")
}

/// Lo que va delante de una línea de ruido de `--watch`.
pub(crate) fn noise_lead(lang: Lang) -> &'static str {
    lang.pick("Ruido: ", "Noise: ")
}

// --- why --last ---------------------------------------------------------------------------------

/// La primera línea: cuántos eventos hay y cuántos importan. `program`: el que se pidió.
pub(crate) fn log_summary(
    lang: Lang,
    events: usize,
    relevant: u64,
    program: Option<&str>,
    noise: u64,
) -> String {
    let drops = relevant_and_noise(lang, relevant, program, noise);
    let events = match events {
        1 => lang.pick("1 evento", "1 event").to_owned(),
        _ => tr!(lang, "{events} eventos", "{events} events"),
    };
    tr!(
        lang,
        "Registro de WFP: {events}. {drops}.",
        "WFP log: {events}. {drops}."
    )
}

pub(crate) fn nothing_in_log(lang: Lang, program: Option<&str>) -> String {
    let who = of_program(lang, program);
    tr!(
        lang,
        "Ningún descarte{who} que explicar: o no ha habido, o ya no están en el registro.",
        "No drops{who} to explain: either there have been none, or they are no longer in the log."
    )
}

pub(crate) fn noise_heading(lang: Lang) -> &'static str {
    lang.pick("Ruido, agrupado", "Noise, grouped")
}

pub(crate) fn hidden_noise(lang: Lang, noise: u64, reasons: &[&str]) -> String {
    let noise = noise_drops(lang, noise);
    let reasons = reasons.join(", ");
    tr!(
        lang,
        "Ocultos: {noise} ({reasons}). Para verlos, agrupados: rewall why --last --details",
        "Hidden: {noise} ({reasons}). To see them, grouped: rewall why --last --details"
    )
}

pub(crate) fn drops_not_listed(lang: Lang, n: u64) -> String {
    match n {
        1 => lang
            .pick(
                "Además, 1 descarte no cabe en la lista y no se enseña.",
                "In addition, 1 drop does not fit in the list and is not shown.",
            )
            .to_owned(),
        _ => tr!(
            lang,
            "Además, {n} descartes no caben en la lista y no se enseñan.",
            "In addition, {n} drops do not fit in the list and are not shown."
        ),
    }
}

pub(crate) fn log_is_short(lang: Lang) -> &'static str {
    lang.pick(
        "El registro de WFP solo guarda los últimos 100-150 eventos y se vacía al reiniciar: para \
         no perderte ninguno, rewall why --watch.",
        "The WFP log only keeps the last 100-150 events and is emptied on restart: to avoid missing \
         any, use rewall why --watch.",
    )
}

// --- why --watch --------------------------------------------------------------------------------

pub(crate) fn not_recording(lang: Lang) -> &'static str {
    lang.pick(
        "Aviso: WFP no está registrando los descartes (la recogida de eventos está apagada), así \
         que puede que no llegue ninguno. Para activarla, en una consola de administrador: netsh \
         wfp set options netevents=on",
        "Warning: WFP is not recording drops (event collection is off), so there may be none to \
         see. To turn it on, in an administrator console: netsh wfp set options netevents=on",
    )
}

/// `ctrl_c`: `rewall` atiende Ctrl+C y sale limpio.
pub(crate) fn watching(lang: Lang, program: Option<&str>, ctrl_c: bool) -> String {
    let who = of_program(lang, program);
    let exit = if ctrl_c {
        lang.pick("Ctrl+C para salir.", "Press Ctrl+C to exit.")
    } else {
        lang.pick("Ctrl+C cierra rewall.", "Ctrl+C closes rewall.")
    };
    tr!(
        lang,
        "Vigilando los descartes{who}. {exit}",
        "Watching for drops{who}. {exit}"
    )
}

/// Un programa que ya ha tenido sus explicaciones en este minuto. `count`: los que van sin
/// explicar de él.
pub(crate) fn not_explained(
    lang: Lang,
    time: UtcTime,
    exe: &str,
    count: u64,
    per_minute: u32,
) -> String {
    match count {
        1 => tr!(
            lang,
            "{time}: {exe} tiene bloqueos a otros destinos; 1 va sin explicar (como mucho \
             {per_minute} explicaciones por programa y minuto).",
            "{time}: {exe} has blocks to other destinations; 1 is left unexplained (at most \
             {per_minute} explanations per program and minute)."
        ),
        _ => tr!(
            lang,
            "{time}: {exe} tiene bloqueos a otros destinos; {count} van sin explicar (como mucho \
             {per_minute} explicaciones por programa y minuto).",
            "{time}: {exe} has blocks to other destinations; {count} are left unexplained (at most \
             {per_minute} explanations per program and minute)."
        ),
    }
}

/// Descartes de un filtro que no estaba en la foto y que no se han podido mirar a tiempo: no se ha
/// podido releer, o había demasiados esperando.
pub(crate) fn unknown_filter_summary(lang: Lang, count: u64) -> String {
    match count {
        1 => tr!(
            lang,
            "1 descarte sin explicar: su filtro no estaba en lo leído de WFP y no se ha podido \
             mirar a tiempo. rewall why --last lo explica.",
            "1 drop left unexplained: its filter was not in what was read from WFP and it could not \
             be looked up in time. rewall why --last explains it."
        ),
        _ => tr!(
            lang,
            "{count} descartes sin explicar: su filtro no estaba en lo leído de WFP y no se ha \
             podido mirar a tiempo. rewall why --last los explica.",
            "{count} drops left unexplained: their filter was not in what was read from WFP and it \
             could not be looked up in time. rewall why --last explains them."
        ),
    }
}

pub(crate) fn unexplained_summary(lang: Lang, count: u64) -> String {
    match count {
        1 => tr!(
            lang,
            "1 bloqueo a otro destino sin explicar: rewall why --last lo explica.",
            "1 block to another destination left unexplained: rewall why --last explains it."
        ),
        _ => tr!(
            lang,
            "{count} bloqueos a otros destinos sin explicar: rewall why --last los explica.",
            "{count} blocks to other destinations left unexplained: rewall why --last explains them."
        ),
    }
}

pub(crate) fn subscription_closed(lang: Lang) -> &'static str {
    lang.pick(
        "La suscripción a los eventos de WFP se cerró.",
        "The subscription to WFP events was closed.",
    )
}

/// Un descarte repetido: `count` veces desde `first`; el último, en `last`. `gone`: los filtros que
/// ya no existen que junta el grupo, si son varios.
pub(crate) fn again(
    lang: Lang,
    now: UtcTime,
    exe: &str,
    count: u64,
    gone: Option<GoneCount>,
    (first, last): (UtcTime, UtcTime),
) -> String {
    let (drops, when) = (drops(lang, count), when(lang, first, last));
    let gone = gone.map_or_else(String::new, |g| format!(" {}", from_gone_filters(lang, g)));
    tr!(
        lang,
        "{now} · otra vez {exe} ({drops} en total{gone}, {when}).",
        "{now} · {exe} again ({drops} in total{gone}, {when})."
    )
}

/// Lo último de `--watch`. `lost`: los que no cupieron en la cola. `uncached`: las respuestas del
/// sistema que no cupieron en la caché.
pub(crate) fn watch_summary(
    lang: Lang,
    relevant: u64,
    noise: u64,
    lost: u64,
    uncached: u64,
) -> String {
    let drops = relevant_and_noise(lang, relevant, None, noise);
    let mut text = tr!(
        lang,
        "Suscripción cancelada. {drops}.",
        "Subscription canceled. {drops}."
    );
    match lost {
        0 => {}
        1 => text.push_str(lang.pick(
            " 1 descarte no cupo en la cola y se perdió.",
            " 1 drop did not fit in the queue and was lost.",
        )),
        _ => text.push_str(&tr!(
            lang,
            " {lost} descartes no cupieron en la cola y se perdieron.",
            " {lost} drops did not fit in the queue and were lost."
        )),
    }
    match uncached {
        0 => {}
        1 => text.push_str(lang.pick(
            " 1 respuesta del sistema no cupo en la caché y se preguntó cada vez.",
            " 1 answer from the system did not fit in the cache and was asked for every time.",
        )),
        _ => text.push_str(&tr!(
            lang,
            " {uncached} respuestas del sistema no cupieron en la caché y se preguntaron cada vez.",
            " {uncached} answers from the system did not fit in the cache and were asked for every \
             time."
        )),
    }
    text
}
