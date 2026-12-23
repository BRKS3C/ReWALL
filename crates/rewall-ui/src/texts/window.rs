//! Lo que dice la ventana (R42). La explicación de cada bloqueo la redacta `rewall-diag`.

use rewall_model::{Lang, tr};

use crate::settings::{Background, Theme};
use crate::state::Down;

pub fn blocked_programs(lang: Lang, n: usize) -> String {
    match n {
        0 => lang
            .pick("Ningún programa bloqueado", "No blocked programs")
            .to_owned(),
        1 => lang
            .pick("1 programa bloqueado", "1 blocked program")
            .to_owned(),
        _ => tr!(lang, "{n} programas bloqueados", "{n} blocked programs"),
    }
}

pub fn count(lang: Lang, n: u64) -> String {
    match n {
        1 => lang.pick("1 vez", "1 time").to_owned(),
        _ => tr!(lang, "{n} veces", "{n} times"),
    }
}

/// Cuántas veces y cuándo.
pub fn times(lang: Lang, n: u64, first: &str, last: &str) -> String {
    let count = count(lang, n);
    if first == last {
        format!("{count} · {last}")
    } else {
        tr!(
            lang,
            "{count} · del {first} al {last}",
            "{count} · from {first} to {last}"
        )
    }
}

pub fn muted(lang: Lang) -> &'static str {
    lang.pick("silenciado", "muted")
}

pub fn mute(lang: Lang, muted: bool) -> &'static str {
    if muted {
        lang.pick("Dejar de silenciar este programa", "Unmute this program")
    } else {
        lang.pick("Silenciar este programa", "Mute this program")
    }
}

pub fn details(lang: Lang, shown: bool) -> &'static str {
    if shown {
        lang.pick("Ocultar los detalles", "Hide the details")
    } else {
        lang.pick("Ver los detalles", "Show the details")
    }
}

pub fn unnamed(lang: Lang, store: bool) -> &'static str {
    if store {
        lang.pick("Una app de la Store", "A Store app")
    } else {
        lang.pick("Un programa sin identificar", "An unidentified program")
    }
}

pub fn no_blocks(lang: Lang) -> &'static str {
    lang.pick("No hay bloqueos apuntados", "No blocks recorded")
}

pub fn no_blocks_yet(lang: Lang) -> &'static str {
    lang.pick(
        "Cuando un programa se quede sin internet, aparecerá aquí.",
        "When a program loses its internet connection, it will show up here.",
    )
}

pub fn nothing_found(lang: Lang, search: &str) -> String {
    tr!(
        lang,
        "Ningún bloqueo coincide con «{search}»",
        "No block matches “{search}”"
    )
}

/// Qué hacer cuando no hay servicio.
pub fn what_to_do(lang: Lang, down: Down) -> &'static str {
    match down {
        Down::Stopped => lang.pick(
            "Sin él no se ve el historial de bloqueos. Arranca el servicio «ReWALL» en Servicios de \
             Windows o reinicia el equipo.",
            "The block history cannot be shown without it. Start the “ReWALL” service in Windows \
             Services, or restart the computer.",
        ),
        Down::Unresponsive => lang.pick(
            "Espera un momento. Si sigue así, reinicia el equipo.",
            "Wait a moment. If it stays like this, restart the computer.",
        ),
        Down::OtherVersion => lang.pick(
            "La ventana y el servicio no son de la misma versión. Reinicia el equipo para terminar de \
             actualizar ReWALL.",
            "The window and the service are different versions. Restart the computer to finish \
             updating ReWALL.",
        ),
    }
}

pub fn last_seen(lang: Lang, down: &str) -> String {
    tr!(
        lang,
        "{down}. Esto es lo último que se vio.",
        "{down}. This is the last that was seen."
    )
}

pub fn gone(lang: Lang) -> &'static str {
    lang.pick(
        "El bloqueo que buscabas ya no está en el historial.",
        "The block you were looking for is no longer in the history.",
    )
}

pub fn truncated(lang: Lang, n: usize) -> String {
    tr!(
        lang,
        "El historial es más largo: se enseñan los {n} bloqueos más recientes.",
        "The history is longer: the {n} most recent blocks are shown."
    )
}

pub fn skipped(lang: Lang, n: u64) -> String {
    match n {
        1 => lang
            .pick(
                "Un bloqueo es demasiado grande para enseñarlo.",
                "One block is too large to be shown.",
            )
            .to_owned(),
        _ => tr!(
            lang,
            "{n} bloqueos son demasiado grandes para enseñarlos.",
            "{n} blocks are too large to be shown."
        ),
    }
}

pub fn mute_failed(lang: Lang) -> &'static str {
    lang.pick(
        "No se pudo cambiar. Comprueba que el servicio de ReWALL funciona.",
        "It could not be changed. Check that the ReWALL service is running.",
    )
}

pub fn search(lang: Lang) -> &'static str {
    lang.pick("Buscar programa o filtro", "Search program or filter")
}

pub fn list(lang: Lang) -> &'static str {
    lang.pick("Bloqueos", "Blocks")
}

pub fn why(lang: Lang) -> &'static str {
    lang.pick("Por qué", "Why")
}

pub fn actions_heading(lang: Lang) -> &'static str {
    lang.pick("Qué se puede hacer", "What you can do")
}

pub fn notes_heading(lang: Lang) -> &'static str {
    lang.pick("Notas", "Notes")
}

pub fn detail(lang: Lang) -> &'static str {
    lang.pick("Explicación", "Explanation")
}

pub fn menu(lang: Lang) -> &'static str {
    lang.pick("Menú principal", "Main menu")
}

pub fn about(lang: Lang) -> &'static str {
    lang.pick("Acerca de ReWALL", "About ReWALL")
}

pub fn back(lang: Lang) -> &'static str {
    lang.pick("Volver", "Back")
}

pub fn version(lang: Lang, version: &str) -> String {
    tr!(lang, "Versión {version}", "Version {version}")
}

pub fn appearance(lang: Lang) -> &'static str {
    lang.pick("Apariencia", "Appearance")
}

pub fn background_heading(lang: Lang) -> &'static str {
    lang.pick("Fondo", "Background")
}

pub fn theme_heading(lang: Lang) -> &'static str {
    lang.pick("Tema", "Theme")
}

pub fn background(lang: Lang, background: Background) -> &'static str {
    match background {
        Background::Wall => lang.pick("Muro", "Wall"),
        Background::Radar => lang.pick("Radar de puertos", "Port radar"),
        Background::Grid => lang.pick("Rejilla", "Grid"),
        Background::Circuit => lang.pick("Circuito", "Circuit"),
        Background::Rain => lang.pick("Lluvia", "Code rain"),
        Background::Terminal => lang.pick("Liso", "Plain"),
        Background::System => lang.pick("El de Windows", "Windows default"),
    }
}

pub fn theme(lang: Lang, theme: Theme) -> &'static str {
    match theme {
        Theme::System => lang.pick("Como Windows", "Match Windows"),
        Theme::Light => lang.pick("Claro", "Light"),
        Theme::Dark => lang.pick("Oscuro", "Dark"),
        Theme::Hacker => lang.pick("Modo hacker", "Hacker mode"),
    }
}

pub fn no_background(lang: Lang) -> &'static str {
    lang.pick(
        "Con un tema de contraste no se dibuja ningún fondo.",
        "With a contrast theme no background is drawn.",
    )
}

pub fn not_saved(lang: Lang) -> &'static str {
    lang.pick(
        "No se han podido guardar los ajustes: al cerrar la ventana se perderán.",
        "The settings could not be saved: they will be lost when the window closes.",
    )
}
