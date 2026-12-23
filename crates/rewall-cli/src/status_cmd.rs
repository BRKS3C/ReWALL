//! `rewall status` (R09, R10).

use rewall_diag::{
    EventCollection, StateSource, render_status_json, render_status_text, status_report,
};

use crate::args::StatusArgs;
use crate::system::System;
use crate::texts;
use crate::{Io, copy_name, exit, read_copy, read_live};

pub(crate) fn run(args: &StatusArgs, io: &mut Io<'_>, sys: &dyn System) -> u8 {
    let (snapshot, source, events) = match &args.state {
        Some(path) => match read_copy(path, io) {
            Ok(snapshot) => (
                snapshot,
                StateSource::Copy {
                    file: copy_name(path),
                },
                EventCollection::NotChecked,
            ),
            Err(code) => return code,
        },
        None => match read_live(sys, io) {
            Ok(snapshot) => {
                let events = match sys.event_collection() {
                    Ok(status) => EventCollection::of(&status),
                    Err(reason) => EventCollection::Unknown { reason },
                };
                (snapshot, StateSource::Live, events)
            }
            Err(code) => return code,
        },
    };
    let mut report = status_report(&snapshot, sys.probe(), source);
    report.events = Some(events);
    if args.json {
        match render_status_json(&report, io.lang) {
            Ok(json) => {
                io.out(&format!("{json}\n"));
            }
            Err(e) => {
                io.fail(&texts::json_failed(io.lang, &e));
                return exit::ERROR;
            }
        }
    } else {
        io.out(&render_status_text(&report, io.lang));
    }
    exit::OK
}
