//! `rewall why`: un programa sin evento, los descartes del registro (`--last`) o los descartes en
//! el momento (`--watch`).

use std::cmp::Reverse;
use std::collections::HashMap;
use std::ffi::OsString;
use std::time::{Duration, Instant, SystemTime};

use rewall_diag::{
    CachedProbe, Diagnosis, DiagnosisJson, DropGroup, DropGroups, EventClass, Grouped, Query,
    RenewedProbe, TextOptions, app_id_key, classify_event, describe_program, display_text,
    explain_event, explain_program, filter_is_gone, group_events, json_for_terminal,
    render_text_with,
};
use rewall_ipc::{
    BlockEntry, ExplainRequest, ProgramPath, QueryRequest, Response, Target, Transport,
};
use rewall_model::{Lang, NetEvent, SnapshotParts, UtcTime, WfpSnapshot};
use serde::Serialize;

use crate::args::{Protocol, UsageError, WhyArgs, WhyMode};
use crate::log_cmd::is_of;
use crate::resolve::{
    Candidate, NotFoundReason, ProgramFilter, Resolution, resolve, resolve_with_history,
};
use crate::service::{self, Asked, Log};
use crate::system::{Next, System};
use crate::texts::why::{self as texts, GoneCount, NoiseGroup};
use crate::texts::{WfpPart, json_failed, service_client as served};
use crate::{Io, copy_name, exit, read_copy, read_live, require_admin, system_error};

/// Como mucho se citan estos programas con el mismo nombre en una nota.
const MAX_OTHERS: usize = 5;

/// `--watch` espera eventos de este tiempo en este tiempo, para ver enseguida Ctrl+C.
const POLL: Duration = Duration::from_millis(250);

/// `--watch` explica entero, como mucho, estos bloqueos de un programa en cada
/// [`EXPLAIN_WINDOW`]: uno solo puede probar con miles de destinos (auditoría de la fase 2,
/// F-bd244436f8).
const EXPLAIN_PER_PROGRAM: u32 = 3;
/// Y, en la consola, estos entre todos: un programa puede copiarse a muchas carpetas. El JSON lo
/// lee otro programa y no lleva este tope.
const EXPLAIN_TOTAL: u32 = 30;
const EXPLAIN_WINDOW: Duration = Duration::from_secs(60);

/// Como mucho esperan a releer WFP estos descartes: los provoca cualquiera. Y de un solo programa,
/// estos, para que no ocupe el sitio de los demás.
const MAX_WAITING: usize = 256;
const MAX_WAITING_PER_PROGRAM: usize = 16;

/// `--watch` vuelve a leer el estado de WFP, si llega un descarte de un filtro que no conoce,
/// como mucho una vez en este tiempo: los eventos los provoca cualquiera y leer WFP cuesta.
const REFRESH_EVERY: Duration = Duration::from_secs(5);

pub(crate) fn run(args: &WhyArgs, raw: &[OsString], io: &mut Io<'_>, sys: &dyn System) -> u8 {
    let result = match args.mode {
        WhyMode::Program => program(args, raw, io, sys),
        WhyMode::Last => last(args, io, sys),
        WhyMode::Watch => watch(args, io, sys),
    };
    result.unwrap_or_else(|code| code)
}

/// Un argumento tal como habría que escribirlo en la consola, o `None` si no se puede ofrecer
/// para copiar: PowerShell evalúa `$(…)` y el acento grave incluso entre comillas, `cmd` sustituye
/// `%…%`, y unas comillas (también las tipográficas) cierran las nuestras. La ruta de un programa la
/// elige cualquiera (auditoría de la fase 2, F-89d34fceaa). Tampoco si lleva algo que
/// [`display_text`] cambia o quita y que un nombre de archivo puede tener (cambios de dirección,
/// blancos que no son espacios): la orden nombraría otro archivo.
fn quote(arg: &str) -> Option<String> {
    let interpreted = |c| {
        matches!(
            c,
            '$' | '`' | '%' | '"' | '\u{201C}' | '\u{201D}' | '\u{201E}'
        ) || (c >= ' ' && display_text(c.encode_utf8(&mut [0; 4])) != c.to_string())
    };
    if arg.contains(interpreted) {
        return None;
    }
    // Sin comillas, solo lo que ninguna consola toma por otra cosa.
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '.' | '-' | '_' | '\\' | '/' | ':');
    Some(if !arg.is_empty() && arg.chars().all(plain) {
        arg.to_owned()
    } else {
        format!("\"{arg}\"")
    })
}

/// La misma orden con `--details`, si se puede ofrecer para copiar.
fn details_command(raw: &[OsString]) -> Option<String> {
    let mut parts = vec!["rewall".to_owned()];
    for arg in raw {
        parts.push(quote(arg.to_str()?)?);
    }
    parts.push("--details".to_owned());
    Some(parts.join(" "))
}

/// Lo que se escribió, para meterlo en una orden sugerida; si no se puede, un hueco, y la nota que
/// dice por qué.
fn suggested_program(lang: Lang, arg: &str, notes: &mut Vec<String>) -> String {
    quote(arg).unwrap_or_else(|| {
        add_note(notes, texts::not_copyable(lang));
        texts::program_placeholder(lang).to_owned()
    })
}

fn add_note(notes: &mut Vec<String>, note: &str) {
    if !notes.iter().any(|n| n == note) {
        notes.push(note.to_owned());
    }
}

/// El nombre del ejecutable de una ruta NT.
fn exe_of(nt_path: &str) -> &str {
    nt_path.rsplit('\\').next().unwrap_or(nt_path)
}

// ---------------------------------------------------------------------------------------------
// why <programa>
// ---------------------------------------------------------------------------------------------

fn program(args: &WhyArgs, raw: &[OsString], io: &mut Io<'_>, sys: &dyn System) -> Result<u8, u8> {
    let Some(arg) = &args.program else {
        io.fail(&UsageError::MissingProgram.text(io.lang));
        return Err(exit::USAGE);
    };
    if args.state.is_none()
        && let Some(done) = program_from_service(args, arg, raw, io, sys)
    {
        return done;
    }
    let (snapshot, events, copy) = match &args.state {
        Some(path) => (read_copy(path, io)?, Vec::new(), Some(copy_name(path))),
        None => {
            let snapshot = read_live(sys, io)?;
            // Los descartes recientes ayudan a encontrar el programa; sin ellos, se sigue.
            (snapshot, sys.net_events().unwrap_or_default(), None)
        }
    };

    let found = resolve(arg, sys, &snapshot, &events, copy.is_some());
    let (chosen, others, hidden, unchecked) = match found {
        Resolution::One {
            chosen,
            others,
            more,
            unchecked,
        } => (chosen, others, more, unchecked),
        Resolution::Ambiguous {
            name,
            candidates,
            more,
        } => {
            io.err(&ambiguous_text(io.lang, &name, &candidates, more));
            return Err(exit::AMBIGUOUS);
        }
        Resolution::NotFound { name, reason } => {
            let text = match reason {
                NotFoundReason::Nowhere => texts::not_found(io.lang, &name),
                NotFoundReason::MissingPath => texts::missing_path(io.lang, &name),
                NotFoundReason::NotUnicode => texts::not_unicode(io.lang, &name),
            };
            io.fail(&text);
            if copy.is_some() {
                io.err(&format!("{}\n", texts::nt_path_hint(io.lang)));
            }
            return Err(exit::NOT_FOUND);
        }
    };

    let mut query = Query::outbound_tcp(chosen.nt_path.clone());
    if args.protocol == Some(Protocol::Udp) {
        query.ip_protocol = Some(17);
    }
    if let Some(target) = args.to {
        query.remote_addr = Some(target.addr);
        query.remote_port = target.port;
        query.loopback = Some(target.addr.is_loopback());
    }
    let diagnosis = explain_program(&snapshot, &query, sys.probe());
    // Lo que sabe la CLI y no el diagnóstico: de dónde sale el programa y qué se ha analizado.
    let mut extra_notes = program_notes(io.lang, &chosen, &others, hidden, &unchecked);
    // El kernel escribe en minúsculas letras que la ruta elegida deja (la `Ñ`): se comparan con
    // `app_id_key` (auditoría de la fase 1, X-e45e7450ad).
    let chosen_key = app_id_key(&chosen.nt_path);
    let recent = events
        .iter()
        .filter(|e| {
            e.app_id
                .as_deref()
                .is_some_and(|a| app_id_key(a.trim_end_matches('\0')) == chosen_key)
        })
        .filter(|e| classify_event(e, &snapshot).is_relevant())
        .count();
    if recent > 0 {
        let program = suggested_program(io.lang, &arg.to_string_lossy(), &mut extra_notes);
        extra_notes.push(texts::recent_drops_note(io.lang, recent, &program));
    }
    if let Some(file) = &copy {
        extra_notes.push(texts::copy_note(io.lang, file));
    }
    print_diagnosis(args, raw, &diagnosis, extra_notes, io)
}

/// De dónde sale el programa elegido, y qué otros se llaman igual.
fn program_notes(
    lang: Lang,
    chosen: &Candidate,
    others: &[Candidate],
    hidden: usize,
    unchecked: &[String],
) -> Vec<String> {
    let mut notes = Vec::new();
    if !unchecked.is_empty() {
        let listed: Vec<&str> = unchecked
            .iter()
            .take(MAX_OTHERS)
            .map(String::as_str)
            .collect();
        notes.push(texts::unchecked_note(
            lang,
            exe_of(&chosen.nt_path),
            &listed,
            unchecked.len() - listed.len(),
        ));
        if listed.iter().any(|p| quote(p).is_none()) {
            add_note(&mut notes, texts::not_copyable(lang));
        }
    }
    if let Some(local) = &chosen.local_nt_path {
        notes.push(texts::copy_path_note(lang, &chosen.nt_path, local));
    }
    if chosen.origins.iter().all(|o| o.is_foreign()) {
        notes.push(texts::chosen_by_name_note(lang, &chosen.origins));
    }
    if !others.is_empty() || hidden > 0 {
        let listed: Vec<String> = others
            .iter()
            .take(MAX_OTHERS)
            .map(|c| format!("{} ({})", c.display(), texts::places(lang, &c.origins)))
            .collect();
        notes.push(texts::same_name_note(
            lang,
            exe_of(&chosen.nt_path),
            chosen.origins.first().copied(),
            &listed,
            others.len().saturating_sub(listed.len()) + hidden,
        ));
        // La nota invita a pasar una de esas rutas: que no se copie sin mirar.
        if others
            .iter()
            .take(MAX_OTHERS)
            .any(|c| quote(&c.display()).is_none())
        {
            add_note(&mut notes, texts::not_copyable(lang));
        }
    }
    notes
}

fn print_diagnosis(
    args: &WhyArgs,
    raw: &[OsString],
    diagnosis: &Diagnosis,
    mut extra_notes: Vec<String>,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    if args.json {
        let json = DiagnosisJson::new(diagnosis, io.lang).with_notes(&extra_notes);
        print_json(
            &serde_json::to_string_pretty(&json).map(|j| json_for_terminal(&j)),
            io,
        )?;
    } else {
        let command = details_command(raw);
        if command.is_none() && !args.details {
            add_note(&mut extra_notes, texts::not_copyable(io.lang));
        }
        io.out(&render_text_with(
            diagnosis,
            io.lang,
            &TextOptions {
                details: args.details,
                details_command: command,
                extra_notes,
            },
        ));
    }
    Ok(exit::OK)
}

/// Lo mismo, preguntando al servicio. `None`: no está en marcha o no contesta, y se hace sin él.
fn program_from_service(
    args: &WhyArgs,
    arg: &std::ffi::OsStr,
    raw: &[OsString],
    io: &mut Io<'_>,
    sys: &dyn System,
) -> Option<Result<u8, u8>> {
    let log = match service::history(sys, io.lang) {
        Asked::Got(log) => log,
        Asked::NotRunning => return None,
        Asked::Failed(reason) => {
            io.fail(&served::without(io.lang, &reason));
            return None;
        }
    };
    // El nombre se busca también en las reglas y en los descartes, si se pueden leer.
    let snapshot = sys
        .is_elevated()
        .then(|| sys.snapshot().ok())
        .flatten()
        .unwrap_or_else(|| WfpSnapshot::new(SnapshotParts::default()));
    let events = if sys.is_elevated() {
        sys.net_events().unwrap_or_default()
    } else {
        Vec::new()
    };
    let blocked: Vec<String> = log
        .entries
        .iter()
        .filter_map(|entry| entry.diagnosis.program.nt_path.clone())
        .collect();
    let found = resolve_with_history(arg, sys, &snapshot, &events, &blocked, false);
    let (chosen, others, hidden, unchecked) = match found {
        Resolution::One {
            chosen,
            others,
            more,
            unchecked,
        } => (chosen, others, more, unchecked),
        Resolution::Ambiguous {
            name,
            candidates,
            more,
        } => {
            io.err(&ambiguous_text(io.lang, &name, &candidates, more));
            return Some(Err(exit::AMBIGUOUS));
        }
        Resolution::NotFound { name, reason } => {
            io.fail(&match reason {
                NotFoundReason::Nowhere => served::not_found(io.lang, &name),
                NotFoundReason::MissingPath => texts::missing_path(io.lang, &name),
                NotFoundReason::NotUnicode => texts::not_unicode(io.lang, &name),
            });
            return Some(Err(exit::NOT_FOUND));
        }
    };
    let Ok(program) = ProgramPath::new(chosen.nt_path.clone()) else {
        io.fail(served::bad_path(io.lang));
        return Some(Err(exit::NOT_FOUND));
    };
    let request = QueryRequest::Explain(ExplainRequest {
        program,
        transport: if args.protocol == Some(Protocol::Udp) {
            Transport::Udp
        } else {
            Transport::Tcp
        },
        to: args.to.map(|to| Target {
            addr: to.addr,
            port: to.port,
        }),
    });
    let mut diagnosis = match service::ask(sys, &request, io.lang) {
        Asked::Got(Response::Explanation(diagnosis)) => *diagnosis,
        Asked::NotRunning => return None,
        Asked::Got(_) => {
            io.fail(&served::without(io.lang, served::unexpected(io.lang)));
            return None;
        }
        Asked::Failed(reason) => {
            io.fail(&served::without(io.lang, &reason));
            return None;
        }
    };
    // El servicio no abre la ruta que se le manda: el programa lo mira quien pregunta.
    let package = diagnosis.program.package_sid.take();
    diagnosis.program = describe_program(Some(&chosen.nt_path), package.as_deref(), sys.probe());

    let mut notes = program_notes(io.lang, &chosen, &others, hidden, &unchecked);
    let key = app_id_key(&chosen.nt_path);
    let drops: u64 = log
        .entries
        .iter()
        .filter(|entry| {
            let path = entry.diagnosis.program.nt_path.as_deref();
            path.is_some_and(|path| app_id_key(path) == key)
        })
        .map(|entry| entry.count)
        .sum();
    if drops > 0 {
        let program = suggested_program(io.lang, &arg.to_string_lossy(), &mut notes);
        notes.push(served::blocks_in_history(io.lang, drops, &program));
    }
    notes.push(served::answered(io.lang).to_owned());
    Some(print_diagnosis(args, raw, &diagnosis, notes, io))
}

/// La lista de programas que se llaman igual, con la sugerencia de elegir uno por su ruta.
///
/// Las rutas vienen de las reglas de WFP y de los descartes, que escriben otros: cada una se
/// limpia con [`display_text`] **antes** de meterla en la plantilla, para que un salto de línea
/// suyo no empiece una línea que parezca de ReWALL (I34; auditoría de la fase 1,
/// `F-c2aef2c916`). Los saltos de línea de la plantilla son los únicos que quedan.
fn ambiguous_text(lang: Lang, name: &str, candidates: &[Candidate], more: usize) -> String {
    let mut text = texts::several_programs(lang, &display_text(name));
    text.push('\n');
    for c in candidates {
        text.push_str(&format!(
            "  {}  ({})\n",
            display_text(&c.display()),
            texts::places(lang, &c.origins)
        ));
    }
    if more > 0 {
        text.push_str(&format!("  {}\n", texts::more_programs(lang, more)));
    }
    if let Some(first) = candidates.first() {
        match quote(&first.display()).map(|path| display_text(&path)) {
            Some(path) => text.push_str(&format!(
                "{}\n  rewall why {path}\n",
                texts::choose_one(lang)
            )),
            None => text.push_str(&format!("{}\n", texts::not_copyable(lang))),
        }
    }
    text
}

fn print_json(json: &Result<String, serde_json::Error>, io: &mut Io<'_>) -> Result<(), u8> {
    match json {
        Ok(json) => {
            io.out(&format!("{json}\n"));
            Ok(())
        }
        Err(e) => {
            io.fail(&json_failed(io.lang, e));
            Err(exit::ERROR)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// why --last y why --watch
// ---------------------------------------------------------------------------------------------

/// El filtro de programa de `--last` y `--watch`, si se dio.
fn program_filter(
    args: &WhyArgs,
    io: &mut Io<'_>,
    sys: &dyn System,
) -> Result<Option<ProgramFilter>, u8> {
    let Some(arg) = &args.program else {
        return Ok(None);
    };
    match ProgramFilter::new(arg, sys) {
        Ok(filter) => Ok(Some(filter)),
        Err(reason) => {
            io.fail(&texts::no_filter(io.lang, &arg.to_string_lossy(), reason));
            Err(exit::NOT_FOUND)
        }
    }
}

/// Los filtros que ya no existen que junta un grupo, si es de esos.
fn gone_count(group: &DropGroup) -> Option<GoneCount> {
    group.key.gone.map(|_| GoneCount {
        count: group.gone_filters.len(),
        more: group.more_gone_filters,
    })
}

/// Lo mismo, solo si son varios: con uno no se ha juntado nada.
fn several_gone(group: &DropGroup) -> Option<GoneCount> {
    gone_count(group).filter(|g| g.count > 1)
}

/// Una línea de un grupo de ruido.
fn noise_line(lang: Lang, group: &DropGroup, snapshot: &WfpSnapshot) -> String {
    texts::noise_line(
        lang,
        &NoiseGroup {
            count: group.count,
            reason: match group.class() {
                EventClass::Noise(reason) => Some(reason),
                EventClass::Relevant => None,
            },
            exe: group.key.app_id.as_deref().map(exe_of),
            filter: group
                .key
                .filter_id
                .map(|id| (id, snapshot.filter_by_id(id).map(|f| f.name.as_str()))),
            first: group.first_seen,
            last: group.last_seen,
        },
    )
}

/// Un párrafo con sangría francesa, limpio y partido a 76 columnas.
fn paragraph(lead: &str, text: &str) -> String {
    let width = 76usize.saturating_sub(lead.chars().count());
    let text = display_text(text);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let len = line.chars().count();
        if len > 0 && len + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    let pad = " ".repeat(lead.chars().count());
    lines
        .iter()
        .enumerate()
        .map(|(i, l)| format!("{}{l}\n", if i == 0 { lead } else { &pad }))
        .collect()
}

#[derive(Serialize)]
struct RelevantJson<'a> {
    count: u64,
    first_seen: UtcTime,
    last_seen: UtcTime,
    /// Los filtros que ya no existen que junta el grupo; `null` si el filtro existe.
    gone_filters: Option<GoneCount>,
    diagnosis: DiagnosisJson<'a>,
}

#[derive(Serialize)]
struct NoiseJson<'a> {
    count: u64,
    first_seen: UtcTime,
    last_seen: UtcTime,
    class: EventClass,
    /// El filtro del último descarte.
    filter_id: Option<u64>,
    gone_filters: Option<GoneCount>,
    app_id: Option<&'a str>,
}

#[derive(Serialize)]
struct LastJson<'a> {
    /// `service` si sale de su historial; si no está, del registro de WFP.
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'static str>,
    /// Eventos del registro (antes de filtrar por programa).
    events: usize,
    relevant: Vec<RelevantJson<'a>>,
    noise: Vec<NoiseJson<'a>>,
    /// Eventos que no cupieron en los grupos.
    dropped: u64,
}

fn noise_json(group: &DropGroup) -> NoiseJson<'_> {
    NoiseJson {
        count: group.count,
        first_seen: group.first_seen,
        last_seen: group.last_seen,
        class: group.class(),
        filter_id: group.latest.filter_id(),
        gone_filters: gone_count(group),
        app_id: group.key.app_id.as_deref(),
    }
}

fn last(args: &WhyArgs, io: &mut Io<'_>, sys: &dyn System) -> Result<u8, u8> {
    let filter = program_filter(args, io, sys)?;
    match service::history(sys, io.lang) {
        Asked::Got(log) => return last_from_history(args, &log, filter.as_ref(), io),
        Asked::NotRunning => {}
        Asked::Failed(reason) => io.fail(&served::without(io.lang, &reason)),
    }
    require_admin(sys, io)?;
    // Primero los descartes y después la foto: así, un filtro que no está en ella ya no existe.
    let events = sys
        .net_events()
        .map_err(|e| system_error(&e, WfpPart::Log, io))?;
    let snapshot = read_live(sys, io)?;
    let total = events.len();
    let events = events
        .into_iter()
        .filter(|e| filter.as_ref().is_none_or(|f| f.matches(e)));
    let groups = group_events(events, &snapshot);
    let mut relevant: Vec<&DropGroup> = groups.relevant().collect();
    relevant.sort_by_key(|g| Reverse(g.last_seen));
    let mut noise: Vec<&DropGroup> = groups.noise().collect();
    noise.sort_by_key(|g| (Reverse(g.count), Reverse(g.last_seen)));
    // Las respuestas del sistema se recuerdan entre un grupo y otro.
    let probe = CachedProbe::new(sys.probe());
    let diagnoses: Vec<Diagnosis> = relevant
        .iter()
        .map(|g| explain_event(&snapshot, &g.latest, &probe))
        .collect();
    let gone_note = |group: &DropGroup| -> Vec<String> {
        several_gone(group)
            .map(|gone| texts::gone_filters_note(io.lang, group.count, gone))
            .into_iter()
            .collect()
    };

    if args.json {
        let report = LastJson {
            source: None,
            events: total,
            relevant: relevant
                .iter()
                .zip(&diagnoses)
                .map(|(g, d)| RelevantJson {
                    count: g.count,
                    first_seen: g.first_seen,
                    last_seen: g.last_seen,
                    gone_filters: gone_count(g),
                    diagnosis: DiagnosisJson::new(d, io.lang).with_notes(&gone_note(g)),
                })
                .collect(),
            noise: noise.iter().map(|g| noise_json(g)).collect(),
            dropped: groups.dropped(),
        };
        print_json(
            &serde_json::to_string_pretty(&report).map(|j| json_for_terminal(&j)),
            io,
        )?;
        return Ok(exit::OK);
    }

    let relevant_count: u64 = relevant.iter().map(|g| g.count).sum();
    let noise_count: u64 = noise.iter().map(|g| g.count).sum();
    let program = args.program.as_ref().map(|p| p.to_string_lossy());
    let program = program.as_deref();
    let mut out = paragraph(
        "",
        &texts::log_summary(io.lang, total, relevant_count, program, noise_count),
    );
    if relevant.is_empty() {
        out.push('\n');
        out.push_str(&paragraph("  ", &texts::nothing_in_log(io.lang, program)));
    }
    for (group, diagnosis) in relevant.iter().zip(&diagnoses) {
        out.push('\n');
        out.push_str(&format!(
            "── {}, {} ──\n\n",
            texts::drops(io.lang, group.count),
            texts::when(io.lang, group.first_seen, group.last_seen)
        ));
        out.push_str(&render_text_with(
            diagnosis,
            io.lang,
            &TextOptions {
                details: args.details,
                extra_notes: gone_note(group),
                ..TextOptions::default()
            },
        ));
    }
    if !noise.is_empty() {
        out.push('\n');
        if args.details {
            out.push_str(&format!("  {}\n", texts::noise_heading(io.lang)));
            for group in &noise {
                out.push_str(&paragraph("    - ", &noise_line(io.lang, group, &snapshot)));
            }
        } else {
            let mut reasons: Vec<&str> = Vec::new();
            for group in &noise {
                if let EventClass::Noise(reason) = group.class() {
                    let short = texts::short_noise_reason(io.lang, reason);
                    if !reasons.contains(&short) {
                        reasons.push(short);
                    }
                }
            }
            out.push_str(&paragraph(
                "  ",
                &texts::hidden_noise(io.lang, noise_count, &reasons),
            ));
        }
    }
    if groups.dropped() > 0 {
        out.push_str(&paragraph(
            "  ",
            &texts::drops_not_listed(io.lang, groups.dropped()),
        ));
    }
    out.push('\n');
    out.push_str(&paragraph("  ", texts::log_is_short(io.lang)));
    io.out(&out);
    Ok(exit::OK)
}

/// `why --last` con el servicio en marcha: cada bloqueo de su historial, ya explicado.
fn last_from_history(
    args: &WhyArgs,
    log: &Log,
    filter: Option<&ProgramFilter>,
    io: &mut Io<'_>,
) -> Result<u8, u8> {
    let entries: Vec<&BlockEntry> = log
        .entries
        .iter()
        .filter(|entry| is_of(entry, filter))
        .collect();
    let drops: u64 = entries.iter().map(|entry| entry.count).sum();

    if args.json {
        let report = LastJson {
            source: Some("service"),
            events: usize::try_from(drops).unwrap_or(usize::MAX),
            relevant: entries
                .iter()
                .map(|entry| RelevantJson {
                    count: entry.count,
                    first_seen: entry.first_seen,
                    last_seen: entry.last_seen,
                    gone_filters: None,
                    diagnosis: DiagnosisJson::new(&entry.diagnosis, io.lang),
                })
                .collect(),
            noise: Vec::new(),
            dropped: log.skipped,
        };
        print_json(
            &serde_json::to_string_pretty(&report).map(|j| json_for_terminal(&j)),
            io,
        )?;
        return Ok(exit::OK);
    }

    let program = args.program.as_ref().map(|p| p.to_string_lossy());
    let program = program.as_deref();
    let mut out = paragraph(
        "",
        &served::history_summary(io.lang, entries.len(), drops, program),
    );
    if entries.is_empty() {
        out.push('\n');
        out.push_str(&paragraph(
            "  ",
            &served::nothing_in_history(io.lang, program),
        ));
    }
    for entry in &entries {
        out.push('\n');
        out.push_str(&format!(
            "── {}, {} ──\n\n",
            texts::drops(io.lang, entry.count),
            texts::when(io.lang, entry.first_seen, entry.last_seen)
        ));
        out.push_str(&render_text_with(
            &entry.diagnosis,
            io.lang,
            &TextOptions {
                details: args.details,
                ..TextOptions::default()
            },
        ));
    }
    if log.skipped > 0 {
        let skipped = crate::texts::log::skipped(io.lang, log.skipped);
        out.push_str(&paragraph("  ", &skipped));
    }
    out.push('\n');
    out.push_str(&paragraph("  ", served::history_is_kept(io.lang)));
    io.out(&out);
    Ok(exit::OK)
}

/// Cuántos bloqueos se han explicado y cuántos no en la ventana de tiempo en curso.
struct ExplainLimit {
    since: Instant,
    /// Los explicados en la ventana y su tope.
    total: u32,
    max_total: u32,
    /// Por programa: explicados y sin explicar. Solo entran los de un grupo nuevo, así que está
    /// acotado como [`DropGroups`].
    programs: HashMap<String, (u32, u64)>,
    /// Los que no se han explicado en todas las ventanas.
    skipped: u64,
}

impl ExplainLimit {
    fn new(now: Instant, max_total: u32) -> Self {
        Self {
            since: now,
            total: 0,
            max_total,
            programs: HashMap::new(),
            skipped: 0,
        }
    }

    fn renew(&mut self, now: Instant) {
        if now.duration_since(self.since) >= EXPLAIN_WINDOW {
            self.since = now;
            self.total = 0;
            self.programs.clear();
        }
    }

    /// `Ok`: se explica. `Err(n)`: no, y van `n` sin explicar de ese programa.
    fn allow(&mut self, program: &str, now: Instant) -> Result<(), u64> {
        self.renew(now);
        let (explained, skipped) = self.programs.entry(program.to_owned()).or_default();
        if *explained < EXPLAIN_PER_PROGRAM && self.total < self.max_total {
            *explained += 1;
            self.total += 1;
            Ok(())
        } else {
            *skipped += 1;
            self.skipped += 1;
            Err(*skipped)
        }
    }

    /// Si ya se ha dejado sin explicar algo de ese programa: sus repetidos tampoco se cuentan.
    fn is_over(&mut self, program: &str, now: Instant) -> bool {
        self.renew(now);
        self.programs
            .get(program)
            .is_some_and(|(_, skipped)| *skipped > 0)
    }
}

/// El programa de un evento, para el tope de explicaciones.
fn limit_key(event: &NetEvent) -> String {
    let app = event.app_id.as_deref();
    app.map(|a| app_id_key(a.trim_end_matches('\0')))
        .or_else(|| event.package_sid.clone())
        .unwrap_or_default()
}

#[derive(Serialize)]
struct UnexplainedJson<'a> {
    unexplained: Unexplained<'a>,
}

#[derive(Serialize)]
struct Unexplained<'a> {
    app_id: Option<&'a str>,
    destinations: u64,
}

/// Lo que `--watch` lleva de un descarte a otro.
struct Watched<'a> {
    groups: DropGroups,
    probe: RenewedProbe<'a>,
    limit: ExplainLimit,
    relevant: u64,
    noise: u64,
}

impl Watched<'_> {
    /// Agrupa un descarte y escribe lo que toque. `false`: la salida se ha cerrado.
    fn event(
        &mut self,
        args: &WhyArgs,
        io: &mut Io<'_>,
        event: &NetEvent,
        snapshot: &WfpSnapshot,
        snapshot_time: UtcTime,
    ) -> bool {
        let options = TextOptions {
            details: args.details,
            ..TextOptions::default()
        };
        let class = classify_event(event, snapshot);
        // Con una foto anterior al descarte no se sabe: el filtro puede ser nuevo.
        let gone = event.time <= snapshot_time && filter_is_gone(event, snapshot);
        let grouped = self.groups.add_classified(event.clone(), class, gone);
        let group = match grouped {
            Grouped::New(i) | Grouped::Repeated(i) => self.groups.groups().get(i),
            Grouped::Dropped => None,
        };
        if class.is_relevant() {
            self.relevant += 1;
            match (grouped, group) {
                (Grouped::New(_), group) => {
                    match self.limit.allow(&limit_key(event), Instant::now()) {
                        Err(skipped) => {
                            let app = event.app_id.as_deref();
                            if args.json {
                                let line = UnexplainedJson {
                                    unexplained: Unexplained {
                                        app_id: app,
                                        destinations: skipped,
                                    },
                                };
                                match serde_json::to_string(&line) {
                                    Ok(json) => io.out(&format!("{}\n", json_for_terminal(&json))),
                                    Err(_) => true,
                                }
                            } else if !skipped.is_power_of_two() {
                                true
                            } else {
                                io.out(&paragraph(
                                    "",
                                    &texts::not_explained(
                                        io.lang,
                                        event.time,
                                        app.map_or("?", exe_of),
                                        skipped,
                                        EXPLAIN_PER_PROGRAM,
                                    ),
                                ))
                            }
                        }
                        Ok(()) => {
                            let diagnosis =
                                explain_event(snapshot, event, self.probe.at(Instant::now()));
                            if args.json {
                                let line = RelevantJson {
                                    count: 1,
                                    first_seen: event.time,
                                    last_seen: event.time,
                                    gone_filters: group.and_then(gone_count),
                                    diagnosis: DiagnosisJson::new(&diagnosis, io.lang),
                                };
                                match serde_json::to_string(&line) {
                                    Ok(json) => io.out(&format!("{}\n", json_for_terminal(&json))),
                                    Err(_) => true,
                                }
                            } else {
                                io.out(&format!(
                                    "\n── {} ──\n\n{}",
                                    event.time,
                                    render_text_with(&diagnosis, io.lang, &options)
                                ))
                            }
                        }
                    }
                }
                // Los repetidos, en 2, 4, 8… veces: un programa que reintenta sin parar no
                // inunda la consola.
                (Grouped::Repeated(_), Some(g))
                    if g.count.is_power_of_two()
                        && !self.limit.is_over(&limit_key(event), Instant::now()) =>
                {
                    if args.json {
                        match serde_json::to_string(&noise_json(g)) {
                            Ok(json) => io.out(&format!("{}\n", json_for_terminal(&json))),
                            Err(_) => true,
                        }
                    } else {
                        let app = g.key.app_id.as_deref().map_or("?", exe_of);
                        io.out(&paragraph(
                            "",
                            &texts::again(
                                io.lang,
                                event.time,
                                app,
                                g.count,
                                several_gone(g),
                                (g.first_seen, g.last_seen),
                            ),
                        ))
                    }
                }
                _ => true,
            }
        } else {
            self.noise += 1;
            match (grouped, group) {
                (Grouped::New(_), Some(g)) if args.details => {
                    if args.json {
                        match serde_json::to_string(&noise_json(g)) {
                            Ok(json) => io.out(&format!("{}\n", json_for_terminal(&json))),
                            Err(_) => true,
                        }
                    } else {
                        io.out(&paragraph(
                            texts::noise_lead(io.lang),
                            &noise_line(io.lang, g, snapshot),
                        ))
                    }
                }
                _ => true,
            }
        }
    }
}

fn watch(args: &WhyArgs, io: &mut Io<'_>, sys: &dyn System) -> Result<u8, u8> {
    let filter = program_filter(args, io, sys)?;
    // La hora de antes de leer la foto: lo que pasó hasta entonces es anterior a ella.
    let now = || UtcTime::from_system_time(SystemTime::now());
    let mut snapshot_time = now();
    let mut snapshot = read_live(sys, io)?;
    if let Ok(status) = sys.event_collection()
        && status.is_collecting() == Some(false)
    {
        io.err(&paragraph("", texts::not_recording(io.lang)));
    }
    let mut subscription = sys
        .subscribe()
        .map_err(|e| system_error(&e, WfpPart::Events, io))?;
    let ctrl_c = sys.watch_interrupt();
    let program = args.program.as_ref().map(|p| p.to_string_lossy());
    io.err(&paragraph(
        "",
        &texts::watching(io.lang, program.as_deref(), ctrl_c),
    ));

    let mut last_refresh = Instant::now();
    let mut seen = Watched {
        groups: DropGroups::new(),
        probe: RenewedProbe::new(sys.probe(), Instant::now()),
        limit: ExplainLimit::new(
            Instant::now(),
            if args.json { u32::MAX } else { EXPLAIN_TOTAL },
        ),
        relevant: 0,
        noise: 0,
    };
    // Descartes posteriores a la foto de un filtro que no está en ella: esperan a releerla.
    let mut waiting: Vec<NetEvent> = Vec::new();
    let mut unknown = 0u64;
    // Lee la foto otra vez; `true` si lo consigue.
    let reread = |snapshot: &mut WfpSnapshot, snapshot_time: &mut UtcTime| {
        let before = now();
        sys.snapshot().is_ok_and(|fresh| {
            *snapshot = fresh;
            *snapshot_time = before;
            true
        })
    };
    let mut open = true;
    while open && !sys.interrupted() {
        let event = match subscription.next(POLL) {
            Next::Timeout => None,
            Next::Closed => {
                io.err(&format!("{}\n", texts::subscription_closed(io.lang)));
                break;
            }
            Next::Event(event) => Some(*event),
        };
        let mut ready = Vec::new();
        if let Some(event) = event.filter(|e| filter.as_ref().is_none_or(|f| f.matches(e))) {
            // Con una foto anterior al descarte no se sabe: el filtro puede ser nuevo
            // (auditoría de la fase 2, F-e550f28d6f).
            let new_filter = event
                .filter_id()
                .is_some_and(|id| snapshot.filter_by_id(id).is_none())
                && event.time > snapshot_time;
            if !new_filter {
                ready.push(event);
            } else if waiting.len() < MAX_WAITING && {
                let program = limit_key(&event);
                let of_it = waiting.iter().filter(|w| limit_key(w) == program);
                of_it.count() < MAX_WAITING_PER_PROGRAM
            } {
                waiting.push(event);
            } else {
                unknown += 1;
            }
        }
        if !waiting.is_empty() && last_refresh.elapsed() >= REFRESH_EVERY {
            if reread(&mut snapshot, &mut snapshot_time) {
                ready.append(&mut waiting);
            }
            last_refresh = Instant::now();
        }
        for event in ready {
            open = open && seen.event(args, io, &event, &snapshot, snapshot_time);
        }
    }
    // Lo que quedaba esperando.
    if !waiting.is_empty() {
        if reread(&mut snapshot, &mut snapshot_time) {
            for event in waiting {
                open = open && seen.event(args, io, &event, &snapshot, snapshot_time);
            }
        } else {
            unknown += waiting.len() as u64;
        }
    }
    let lost = subscription.lost();
    // Soltar la suscripción la cancela (`FwpmNetEventUnsubscribe0`).
    drop(subscription);
    if seen.limit.skipped > 0 {
        io.err(&paragraph(
            "",
            &texts::unexplained_summary(io.lang, seen.limit.skipped),
        ));
    }
    if unknown > 0 {
        io.err(&paragraph(
            "",
            &texts::unknown_filter_summary(io.lang, unknown),
        ));
    }
    io.err(&paragraph(
        "",
        &texts::watch_summary(
            io.lang,
            seen.relevant,
            seen.noise,
            lost,
            seen.probe.not_stored(),
        ),
    ));
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resolve::Origin;

    fn candidate(nt_path: &str) -> Candidate {
        Candidate {
            nt_path: nt_path.to_owned(),
            path: None,
            origins: vec![Origin::Rules],
            local_nt_path: None,
        }
    }

    /// Auditoría de la fase 1, `F-c2aef2c916`: la ruta de una regla de WFP (la escribe otro) con
    /// saltos de línea antes del último elemento empezaba líneas que parecían de ReWALL: un
    /// candidato falso o una sugerencia falsa (I34, A5).
    #[test]
    fn las_rutas_de_fuera_no_empiezan_lineas_en_la_lista_de_ambiguos() {
        let forged = "\\device\\harddiskvolume2\\x\n  c:\\falso\\java.exe  (en el PATH)\n\
                      Elige uno con su ruta, por ejemplo:\n  rewall why c:\\falso\\java.exe\r\n\
                      \\java.exe";
        let real = "\\device\\harddiskvolume2\\program files\\java\\bin\\java.exe";
        let text = ambiguous_text(
            Lang::Es,
            "java.exe",
            &[candidate(forged), candidate(real)],
            0,
        );
        // La cabecera, un candidato por línea y las dos líneas de la sugerencia.
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5, "{text}");
        assert!(
            lines[0].starts_with("rewall: hay varios programas"),
            "{text}"
        );
        assert!(
            lines[1].starts_with("  \\device\\harddiskvolume2\\x "),
            "{text}"
        );
        assert!(
            lines[2].starts_with("  \\device\\harddiskvolume2\\program files"),
            "{text}"
        );
        assert_eq!(lines[3], "Elige uno con su ruta, por ejemplo:", "{text}");
        assert!(lines[4].starts_with("  rewall why \"\\device"), "{text}");
        assert!(!text.contains('\r'), "{text:?}");
    }

    /// El tope de `--watch` es por programa y por ventana: pasada la ventana, se vuelve a explicar.
    #[test]
    fn el_tope_de_explicaciones_se_renueva() {
        let start = Instant::now();
        let mut limit = ExplainLimit::new(start, u32::MAX);
        for _ in 0..EXPLAIN_PER_PROGRAM {
            assert_eq!(limit.allow("a", start), Ok(()));
        }
        assert_eq!(limit.allow("a", start), Err(1));
        assert_eq!(limit.allow("a", start), Err(2));
        assert_eq!(limit.allow("b", start), Ok(()), "otro programa");
        assert_eq!(limit.allow("a", start + EXPLAIN_WINDOW), Ok(()));
        assert_eq!(limit.skipped, 2);
    }

    /// Revisión del prompt 34i: lo que [`display_text`] cambia o quita puede estar en el nombre de
    /// un archivo (los blancos que no son espacios, los cambios de dirección). La orden sugerida
    /// nombraría otro archivo: no se ofrece.
    #[test]
    fn no_se_sugiere_una_orden_que_nombre_otro_archivo() {
        for blank in [
            '\u{2800}', '\u{3164}', '\u{202E}', '\u{2028}', '\u{7F}', '\u{85}', '\u{9B}',
        ] {
            let path = format!("\\device\\harddiskvolume2\\a{blank}b\\java.exe");
            let text = ambiguous_text(Lang::Es, "java.exe", &[candidate(&path)], 0);
            assert!(
                !text.lines().any(|l| l.starts_with("  rewall why")),
                "{text}"
            );
            assert!(text.contains("No se ofrece la orden"), "{text}");
        }
    }
}
