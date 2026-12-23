//! Los errores de uso ([`UsageError`]).

use rewall_model::{Lang, tr};

use crate::args::{Needs, UsageError};

/// Detrás de cada error de uso.
pub(crate) fn see_help(lang: Lang) -> &'static str {
    lang.pick(
        "Para ver la ayuda: rewall --help",
        "To see the help: rewall --help",
    )
}

impl Needs {
    fn text(self, lang: Lang) -> &'static str {
        match self {
            Self::Address => lang.pick(
                "una IP, con o sin puerto",
                "an IP address, with or without a port",
            ),
            Self::CopyPath => lang.pick(
                "la ruta de una copia de netsh wfp show state",
                "the path of a netsh wfp show state copy",
            ),
        }
    }
}

impl UsageError {
    pub(crate) fn text(&self, lang: Lang) -> String {
        match self {
            Self::UnknownCommand(command) => tr!(
                lang,
                "orden desconocida: «{command}». Las órdenes son why y status, log para el historial y service para el desarrollo",
                "unknown command: “{command}”. The commands are why and status, log for the history and service for development"
            ),
            Self::UnknownOption(option) => tr!(
                lang,
                "opción desconocida: {option}",
                "unknown option: {option}"
            ),
            Self::UnknownShortOption(option) => tr!(
                lang,
                "opción desconocida: {option}. Si es el nombre del programa, ponlo después de --",
                "unknown option: {option}. If it is the name of the program, put it after --"
            ),
            Self::MissingValue { option, needs } => {
                let needs = needs.text(lang);
                tr!(lang, "{option} necesita {needs}", "{option} needs {needs}")
            }
            Self::UnexpectedValue { option } => tr!(
                lang,
                "{option} no lleva valor",
                "{option} does not take a value"
            ),
            Self::BadAddress(text) => tr!(
                lang,
                "--to necesita una IP, con o sin puerto (192.0.2.1, 192.0.2.1:443 o \
                 [2001:db8::1]:443), y no «{text}». ReWALL no resuelve nombres: no consulta la red",
                "--to needs an IP address, with or without a port (192.0.2.1, 192.0.2.1:443 or \
                 [2001:db8::1]:443), not “{text}”. ReWALL does not resolve names: it does not use \
                 the network"
            ),
            Self::Exclusive(one, other) => tr!(
                lang,
                "{one} y {other} no van juntos: elige uno",
                "{one} and {other} cannot be used together: choose one"
            ),
            Self::ExtraProgram(extra) => tr!(
                lang,
                "sobra «{extra}»: why explica un programa cada vez. Si su ruta tiene espacios, \
                 ponla entre comillas",
                "“{extra}” is one too many: why explains one program at a time. If its path has \
                 spaces, put it in quotes"
            ),
            Self::MissingProgram => lang
                .pick(
                    "falta el programa: rewall why <programa>, rewall why --last o rewall why \
                     --watch",
                    "the program is missing: rewall why <program>, rewall why --last or rewall why \
                     --watch",
                )
                .to_owned(),
            Self::EventsFromCopy { option } => tr!(
                lang,
                "{option} lee los eventos de este PC y no admite --state: una copia de netsh no \
                 trae descartes",
                "{option} reads the events of this PC and does not accept --state: a netsh copy \
                 has no drops in it"
            ),
            Self::EventsWithTarget { option } => tr!(
                lang,
                "--to, --tcp y --udp son para rewall why <programa>, no para {option}: los \
                 descartes ya dicen su conexión",
                "--to, --tcp and --udp are for rewall why <program>, not for {option}: drops \
                 already say what their connection was"
            ),
            Self::StatusWithProgram(extra) => tr!(
                lang,
                "status no lleva programa (sobra «{extra}»)",
                "status does not take a program (“{extra}” is one too many)"
            ),
            Self::NotForStatus { option } => tr!(
                lang,
                "{option} es para why, no para status",
                "{option} is for why, not for status"
            ),
            Self::ServiceAction => lang
                .pick(
                    "service instala o quita ReWALL: rewall service install o rewall service \
                     uninstall",
                    "service installs or removes ReWALL: rewall service install or rewall service \
                     uninstall",
                )
                .to_owned(),
            Self::NotForLog { option } => tr!(
                lang,
                "{option} no vale con log",
                "{option} cannot be used with log"
            ),
            Self::NotForService(extra) => tr!(
                lang,
                "service no lleva nada más (sobra «{extra}»)",
                "service does not take anything else (“{extra}” is one too many)"
            ),
        }
    }
}
