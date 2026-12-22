//! `rewall why`: un programa sin evento, los descartes del registro (`--last`) o los descartes en
//! el momento (`--watch`).

use std::cmp::Reverse;
use std::ffi::OsString;
use std::time::{Duration, Instant, SystemTime};

use rewall_diag::{
    CachedProbe, Diagnosis, DiagnosisJson, DropGroup, DropGroups, EventClass, Grouped, Query,
    TextOptions, app_id_key, classify_event, display_text, explain_event, explain_program,
    filter_is_gone, group_events, json_for_terminal, render_text_with,
};
use rewall_model::{Lang, NetEvent, NetEventKind, UtcTime, WfpSnapshot};
use serde::Serialize;

use crate::args::{Protocol, UsageError, WhyArgs, WhyMode};
use crate::resolve::{Candidate, NotFoundReason, ProgramFilter, Resolution, resolve};
use crate::system::{Next, System};
use crate::texts::why::{self as texts, GoneCount, NoiseGroup};
use crate::texts::{WfpPart, json_failed};
use crate::{Io, copy_name, exit, read_copy, read_live, require_admin, system_error};

/// Como mucho se citan estos programas con el mismo nombre en una nota.
const MAX_OTHERS: usize = 5;

/// `--watch` espera eventos de este tiempo en este tiempo, para ver enseguida Ctrl+C.
const POLL: Duration = Duration::from_millis(250);

/// `--watch` vuelve a leer el estado de WFP, si llega un descarte de un filtro que no conoce,
/// como mucho una vez en este tiempo: los eventos los provoca cualquiera y leer WFP cuesta.
const REFRESH_EVERY: Duration = Duration::from_secs(5);

/// `--watch` recuerda las respuestas del sistema (servicios, archivos, "Programas instalados")
/// durante este tiempo.
const CACHE_TTL: Duration = Duration::from_secs(60);

pub(crate) fn run(args: &WhyArgs, raw: &[OsString], io: &mut Io<'_>, sys: &dyn System) -> u8 {
    let result = match args.mode {
        WhyMode::Program => program(args, raw, io, sys),
        WhyMode::Last => last(args, io, sys),
        WhyMode::Watch => watch(args, io, sys),
    };
    result.unwrap_or_else(|code| code)
}

/// Un argumento tal como habría que escribirlo en la consola.
fn quote(arg: &str) -> String {
    if arg.is_empty() || arg.contains(char::is_whitespace) {
        format!("\"{arg}\"")
    } else {
        arg.to_owned()
    }
}

/// La misma orden con `--details`.
fn details_command(raw: &[OsString]) -> String {
    let mut parts = vec!["rewall".to_owned()];
    parts.extend(raw.iter().map(|a| quote(&a.to_string_lossy())));
    parts.push("--details".to_owned());
    parts.join(" ")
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
    let (snapshot, events, copy) = match &args.state {
        Some(path) => (read_copy(path, io)?, Vec::new(), Some(copy_name(path))),
        None => {
            let snapshot = read_live(sys, io)?;
            // Los descartes recientes ayudan a encontrar el programa; sin ellos, se sigue.
            (snapshot, sys.net_events().unwrap_or_default(), None)
        }
    };

    let (chosen, others, hidden) = match resolve(arg, sys, &snapshot, &events, copy.is_some()) {
        Resolution::One {
            chosen,
            others,
            more,
        } => (chosen, others, more),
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
    let mut extra_notes: Vec<String> = Vec::new();

    if let Some(local) = &chosen.local_nt_path {
        extra_notes.push(texts::copy_path_note(io.lang, &chosen.nt_path, local));
    }
    if chosen.origins.iter().all(|o| o.is_foreign()) {
        extra_notes.push(texts::chosen_by_name_note(io.lang, &chosen.origins));
    }
    if !others.is_empty() || hidden > 0 {
        let listed: Vec<String> = others
            .iter()
            .take(MAX_OTHERS)
            .map(|c| format!("{} ({})", c.display(), texts::places(io.lang, &c.origins)))
            .collect();
        extra_notes.push(texts::same_name_note(
            io.lang,
            exe_of(&chosen.nt_path),
            chosen.origins.first().copied(),
            &listed,
            others.len().saturating_sub(listed.len()) + hidden,
        ));
    }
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
        let program = quote(&arg.to_string_lossy());
        extra_notes.push(texts::recent_drops_note(io.lang, recent, &program));
    }
    if let Some(file) = &copy {
        extra_notes.push(texts::copy_note(io.lang, file));
    }

    if args.json {
        let json = DiagnosisJson::new(&diagnosis, io.lang).with_notes(&extra_notes);
        print_json(
            &serde_json::to_string_pretty(&json).map(|j| json_for_terminal(&j)),
            io,
        )?;
    } else {
        io.out(&render_text_with(
            &diagnosis,
            io.lang,
            &TextOptions {
                details: args.details,
                details_command: Some(details_command(raw)),
                extra_notes,
            },
        ));
    }
    Ok(exit::OK)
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
        text.push_str(&format!(
            "{}\n  rewall why {}\n",
            texts::choose_one(lang),
            quote(&display_text(&first.display()))
        ));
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
        Some(filter) => Ok(Some(filter)),
        None => {
            io.fail(&texts::missing_path_for_drops(
                io.lang,
                &arg.to_string_lossy(),
            ));
            Err(exit::NOT_FOUND)
        }
    }
}

fn filter_id(event: &NetEvent) -> Option<u64> {
    match event.kind {
        NetEventKind::ClassifyDrop { filter_id, .. }
        | NetEventKind::CapabilityDrop { filter_id, .. } => Some(filter_id),
        NetEventKind::Other(_) => None,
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
        filter_id: filter_id(&group.latest),
        gone_filters: gone_count(group),
        app_id: group.key.app_id.as_deref(),
    }
}

fn last(args: &WhyArgs, io: &mut Io<'_>, sys: &dyn System) -> Result<u8, u8> {
    let filter = program_filter(args, io, sys)?;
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

    let mut groups = DropGroups::new();
    let mut last_refresh = Instant::now();
    // Las respuestas del sistema se recuerdan durante CACHE_TTL: un grupo nuevo cuesta buscar
    // en la foto, no recorrer el registro (revisión de seguridad del prompt 13).
    let mut probe = CachedProbe::new(sys.probe());
    let mut probe_since = Instant::now();
    // Respuestas que no cupieron en las cachés ya renovadas (auditoría de la fase 1,
    // F-e51df0231a): se dicen al final.
    let mut uncached = 0u64;
    let (mut relevant, mut noise) = (0u64, 0u64);
    let options = TextOptions {
        details: args.details,
        ..TextOptions::default()
    };
    loop {
        if sys.interrupted() {
            break;
        }
        let event = match subscription.next(POLL) {
            Next::Timeout => continue,
            Next::Closed => {
                io.err(&format!("{}\n", texts::subscription_closed(io.lang)));
                break;
            }
            Next::Event(event) => *event,
        };
        if !filter.as_ref().is_none_or(|f| f.matches(&event)) {
            continue;
        }
        if let Some(id) = filter_id(&event)
            && snapshot.filter_by_id(id).is_none()
            && last_refresh.elapsed() >= REFRESH_EVERY
        {
            let before = now();
            if let Ok(fresh) = sys.snapshot() {
                snapshot = fresh;
                snapshot_time = before;
            }
            last_refresh = Instant::now();
        }
        let class = classify_event(&event, &snapshot);
        // Con una foto anterior al descarte no se sabe: el filtro puede ser nuevo.
        let gone = event.time <= snapshot_time && filter_is_gone(&event, &snapshot);
        let grouped = groups.add_classified(event.clone(), class, gone);
        let group = match grouped {
            Grouped::New(i) | Grouped::Repeated(i) => groups.groups().get(i),
            Grouped::Dropped => None,
        };
        let written = if class.is_relevant() {
            relevant += 1;
            match (grouped, group) {
                (Grouped::New(_), group) => {
                    if probe_since.elapsed() >= CACHE_TTL {
                        uncached = uncached.saturating_add(probe.not_stored());
                        probe = CachedProbe::new(sys.probe());
                        probe_since = Instant::now();
                    }
                    let diagnosis = explain_event(&snapshot, &event, &probe);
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
                // Los repetidos, en 2, 4, 8… veces: un programa que reintenta sin parar no
                // inunda la consola.
                (Grouped::Repeated(_), Some(g)) if g.count.is_power_of_two() => {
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
            noise += 1;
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
                            &noise_line(io.lang, g, &snapshot),
                        ))
                    }
                }
                _ => true,
            }
        };
        if !written {
            break;
        }
    }
    let lost = subscription.lost();
    // Soltar la suscripción la cancela (`FwpmNetEventUnsubscribe0`).
    drop(subscription);
    let uncached = uncached.saturating_add(probe.not_stored());
    io.err(&paragraph(
        "",
        &texts::watch_summary(io.lang, relevant, noise, lost, uncached),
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
}
