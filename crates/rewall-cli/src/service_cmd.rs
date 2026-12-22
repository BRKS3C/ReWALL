//! `rewall service install` y `rewall service uninstall`: instalar y quitar ReWALL durante el
//! desarrollo. Lo hace `rewall_service::setup`.

use crate::args::ServiceAction;
use crate::system::System;
use crate::texts::service;
use crate::{Io, exit};

pub(crate) fn run(action: ServiceAction, io: &mut Io<'_>, sys: &dyn System) -> u8 {
    if !sys.is_elevated() {
        io.err(service::needs_admin(io.lang));
        return exit::NEEDS_ADMIN;
    }
    let done = match action {
        ServiceAction::Install => sys
            .install_service()
            .map(|folder| service::installed(io.lang, &folder)),
        ServiceAction::Uninstall => sys
            .uninstall_service()
            .map(|folder| service::uninstalled(io.lang, folder.as_deref())),
    };
    match done {
        Ok(text) => {
            io.out(&text);
            exit::OK
        }
        Err(failure) => {
            io.fail(&service::failed(io.lang, action, &failure));
            exit::ERROR
        }
    }
}
