//! El historial y los avisos juntos, con un disco y un reloj falsos.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rewall_diag::{Connection, Diagnosis, DropGroup, DropGroups, EventClass, Program, Verdict};
use rewall_ipc::{ChangeRequest, PageLimit, ProgramPath};
use rewall_model::{Direction, NetEvent, NetEventKind, UtcTime};

use super::*;
use crate::alerts::tests::Disk;
use crate::alerts::{Alert, Alerts};

const ME: &str = "S-1-5-21-1-2-3-1001";
const OTHER: &str = "S-1-5-21-1-2-3-1002";
const JAVA: &str = r"\device\harddiskvolume2\java.exe";

fn blocked() -> (DropGroup, Diagnosis) {
    let event = NetEvent {
        time: UtcTime::from_unix_seconds(1_797_897_600),
        kind: NetEventKind::ClassifyDrop {
            filter_id: 7,
            layer_id: 48,
            direction: Direction::Outbound,
            is_loopback: false,
            reauth_reason: 0,
            original_profile: 0,
            current_profile: 0,
        },
        ip_protocol: Some(6),
        local_addr: None,
        remote_addr: Some([192, 0, 2, 1].into()),
        local_port: None,
        remote_port: Some(443),
        app_id: Some(JAVA.to_owned()),
        user_sid: Some(ME.to_owned()),
        package_sid: None,
    };
    let diagnosis = Diagnosis {
        program: Program {
            nt_path: Some(JAVA.to_owned()),
            ..Program::default()
        },
        verdict: Verdict::Blocked,
        connection: Some(Connection {
            time: event.time,
            direction: Some(Direction::Outbound),
            ip_protocol: Some(6),
            local_addr: None,
            local_port: None,
            remote_addr: event.remote_addr,
            remote_port: event.remote_port,
        }),
        query: None,
        filter_id: Some(7),
        layer: None,
        filter: None,
        sublayer: None,
        provider: None,
        strength: None,
        arbitration: None,
        owner: None,
        others: None,
        simulation: Vec::new(),
        case: None,
        actions: Vec::new(),
        notes: Vec::new(),
    };
    let mut groups = DropGroups::new();
    groups.add_classified(event, EventClass::Relevant, false);
    (groups.groups()[0].clone(), diagnosis)
}

#[test]
fn lo_silenciado_sigue_en_el_historial_marcado_y_no_avisa() {
    let disk = Disk::default();
    let clock = Rc::new(Cell::new(Instant::now()));
    let sent: Rc<RefCell<Vec<Delivery>>> = Rc::default();
    let history = History::open(
        Ok(Arc::new(disk.clone())),
        Box::new(|| UtcTime::from_unix_seconds(1_797_897_600)),
    );
    let time = Rc::clone(&clock);
    let out = Rc::clone(&sent);
    let mut desk = Desk::new(
        history,
        Alerts::open(disk.storage()),
        Protected::default(),
        move || time.get(),
        move |delivery| out.borrow_mut().push(delivery),
    );
    let program = ProgramPath::new(JAVA).unwrap();
    desk.change(
        ME,
        ChangeRequest::Mute {
            program: program.clone(),
        },
    )
    .unwrap();

    let (group, diagnosis) = blocked();
    let id = desk.explained(&group, diagnosis).expect("se guarda");
    clock.set(clock.get() + Duration::from_secs(10));
    desk.tick();
    assert!(sent.borrow().is_empty());

    let muted = |desk: &Desk<'_>, viewer: &Viewer, user: &str| {
        let page = desk.page(viewer, user, None, PageLimit::MAX);
        assert_eq!(page.entries.len(), 1);
        page.entries[0].muted
    };
    let me = Viewer::User(ME.to_owned());
    assert!(muted(&desk, &me, ME), "sigue saliendo, marcado");
    assert!(
        !muted(&desk, &Viewer::Administrator, OTHER),
        "es de cada uno"
    );

    desk.change(ME, ChangeRequest::Unmute { program }).unwrap();
    assert!(!muted(&desk, &me, ME));
    assert!(desk.repeated(id, UtcTime::from_unix_seconds(1_797_897_700)));
    clock.set(clock.get() + Duration::from_secs(10));
    desk.tick();
    let sent = sent.borrow();
    assert!(
        matches!(&sent[..], [Delivery { alert: Alert::Show(named), .. }] if named.id == id),
        "{sent:?}"
    );
}
