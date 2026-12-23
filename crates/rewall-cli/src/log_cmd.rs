//! `rewall log`: el historial de bloqueos del servicio (R17).

use rewall_diag::{DiagnosisJson, display_text, json_for_terminal};
use rewall_ipc::{BlockEntry, BlockId};
use rewall_model::UtcTime;
use serde::Serialize;

use crate::args::LogArgs;
use crate::resolve::ProgramFilter;
use crate::service::{self, Asked, Log};
use crate::system::System;
use crate::texts::{self, log as words, why as why_words};
use crate::{Io, exit};

#[derive(Serialize)]
struct EntryJson<'a> {
    id: BlockId,
    count: u64,
    first_seen: UtcTime,
    last_seen: UtcTime,
    muted: bool,
    diagnosis: DiagnosisJson<'a>,
}

#[derive(Serialize)]
struct LogJson<'a> {
    source: &'static str,
    entries: Vec<EntryJson<'a>>,
    /// Los que no han cabido en ningún mensaje.
    skipped: u64,
}

/// Si el programa de un bloqueo es el que se busca.
pub(crate) fn is_of(entry: &BlockEntry, filter: Option<&ProgramFilter>) -> bool {
    filter.is_none_or(|filter| {
        let path = entry.diagnosis.program.nt_path.as_deref();
        path.is_some_and(|path| filter.matches_path(path))
    })
}

pub(crate) fn run(args: &LogArgs, io: &mut Io<'_>, sys: &dyn System) -> u8 {
    let filter = match &args.program {
        Some(arg) => match ProgramFilter::new(arg, sys) {
            Some(filter) => Some(filter),
            None => {
                let arg = arg.to_string_lossy();
                io.fail(&why_words::missing_path_for_drops(io.lang, &arg));
                return exit::NOT_FOUND;
            }
        },
        None => None,
    };
    let log = match service::history(sys, io.lang) {
        Asked::Got(log) => log,
        Asked::NotRunning => {
            io.fail(words::needs_service(io.lang));
            return exit::ERROR;
        }
        Asked::Failed(reason) => {
            io.fail(&words::unreadable(io.lang, &reason));
            return exit::ERROR;
        }
    };
    let Log { entries, skipped } = log;
    let entries: Vec<&BlockEntry> = entries
        .iter()
        .filter(|entry| is_of(entry, filter.as_ref()))
        .collect();

    if args.json {
        let report = LogJson {
            source: "service",
            entries: entries
                .iter()
                .map(|entry| EntryJson {
                    id: entry.id,
                    count: entry.count,
                    first_seen: entry.first_seen,
                    last_seen: entry.last_seen,
                    muted: entry.muted,
                    diagnosis: DiagnosisJson::new(&entry.diagnosis, io.lang),
                })
                .collect(),
            skipped,
        };
        return match serde_json::to_string_pretty(&report) {
            Ok(json) => {
                io.out(&format!("{}\n", json_for_terminal(&json)));
                exit::OK
            }
            Err(e) => {
                io.fail(&texts::json_failed(io.lang, &e));
                exit::ERROR
            }
        };
    }

    let program = args.program.as_ref().map(|p| p.to_string_lossy());
    let program = program.as_deref().map(display_text);
    let mut out = words::summary(io.lang, entries.len(), program.as_deref());
    out.push('\n');
    for entry in &entries {
        out.push('\n');
        out.push_str(&block(entry, io));
    }
    if skipped > 0 {
        out.push_str(&format!("\n{}\n", words::skipped(io.lang, skipped)));
    }
    if !entries.is_empty() {
        out.push_str(&format!("\n{}\n", words::ask_why(io.lang)));
    }
    io.out(&out);
    exit::OK
}

/// Un bloqueo, en tres o cuatro líneas. Las rutas y los nombres los escriben otros: se limpian.
fn block(entry: &BlockEntry, io: &Io<'_>) -> String {
    let diagnosis = &entry.diagnosis;
    let program = &diagnosis.program;
    let name = program.name.as_deref().or(program.exe_name.as_deref());
    let path = program.path.as_deref().or(program.nt_path.as_deref());
    let name = display_text(name.unwrap_or("?"));
    let exe = program.exe_name.as_deref().map(display_text);
    let title = match exe {
        Some(exe) if exe != name => format!("{name} ({exe})"),
        _ => name,
    };
    let muted = if entry.muted {
        format!(" · {}", words::muted(io.lang))
    } else {
        String::new()
    };
    let mut text = format!(
        "{title}: {}, {}{muted}\n",
        why_words::drops(io.lang, entry.count),
        why_words::when(io.lang, entry.first_seen, entry.last_seen),
    );
    if let Some(path) = path {
        text.push_str(&format!("  {}\n", display_text(path)));
    }
    if let Some(filter) = &diagnosis.filter {
        let provider = diagnosis.provider.as_ref().map(|p| display_text(&p.name));
        let by = words::blocked_by(io.lang, &display_text(&filter.name), provider.as_deref());
        text.push_str(&format!("  {by}\n"));
    }
    text
}
