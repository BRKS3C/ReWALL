//! Lo que dice `rewall service`.

use std::path::Path;

use rewall_model::{Lang, tr};
use rewall_service::setup::Failure;

use crate::args::ServiceAction;

/// Sin administrador.
#[rustfmt::skip]
pub(crate) fn needs_admin(lang: Lang) -> &'static str {
    lang.pick(
"\
rewall necesita una consola de administrador para instalar o quitar el servicio.

  - Abre PowerShell o Windows Terminal como administrador (clic derecho, \"Ejecutar como
    administrador\") y repite la orden.
",
"\
rewall needs an administrator console to install or remove the service.

  - Open PowerShell or Windows Terminal as administrator (right-click, \"Run as
    administrator\") and repeat the command.
",
    )
}

pub(crate) fn installed(lang: Lang, folder: &Path) -> String {
    let folder = folder.display();
    tr!(
        lang,
        "ReWALL está instalado en {folder} y su servicio, en marcha. Su icono aparecerá al iniciar sesión; \
         para verlo ya, abre rewall-ui.exe en esa carpeta.\n",
        "ReWALL is installed in {folder} and its service is running. Its icon will appear when you sign \
         in; to see it now, open rewall-ui.exe in that folder.\n"
    )
}

/// `None`: no había nada instalado.
pub(crate) fn uninstalled(lang: Lang, folder: Option<&Path>) -> String {
    let Some(folder) = folder else {
        return lang
            .pick(
                "ReWALL no está instalado: no hay nada que quitar.\n",
                "ReWALL is not installed: there is nothing to remove.\n",
            )
            .to_owned();
    };
    let folder = folder.display();
    tr!(
        lang,
        "ReWALL ya no está instalado: se han borrado su servicio, su icono, su historial y {folder}.\n",
        "ReWALL is no longer installed: its service, its icon, its history and {folder} have been \
         deleted.\n"
    )
}

pub(crate) fn failed(lang: Lang, action: ServiceAction, failure: &Failure) -> String {
    let why = failure.text(lang);
    match action {
        ServiceAction::Install => tr!(
            lang,
            "no se ha instalado ReWALL: {why}",
            "ReWALL has not been installed: {why}"
        ),
        ServiceAction::Uninstall => tr!(
            lang,
            "no se ha quitado ReWALL: {why}",
            "ReWALL has not been removed: {why}"
        ),
    }
}
