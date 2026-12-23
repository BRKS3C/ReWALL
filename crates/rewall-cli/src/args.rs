//! Los argumentos de `rewall`, con un analizador hecho a mano: la gramática es pequeña, los
//! errores son datos ([`UsageError`]) que se redactan en el idioma de Windows y no añade
//! dependencias ni tamaño (`PLANS.md`, "Decisiones tomadas": `clap` sumaba unos 450 KiB al binario
//! y sus mensajes están solo en inglés).
//!
//! Las opciones pueden ir en cualquier orden después de la orden, como `--opción valor` o
//! `--opción=valor`; tras `--`, todo es el programa.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// Lo que pide la línea de órdenes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    Help,
    Version,
    Why(WhyArgs),
    Status(StatusArgs),
    Log(LogArgs),
    Service(ServiceAction),
}

/// Qué hace `service`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceAction {
    Install,
    Uninstall,
}

/// Qué explica `why`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WhyMode {
    /// Un programa, sin evento: el simulador de arbitraje.
    Program,
    /// Los descartes del registro de WFP.
    Last,
    /// Los descartes en el momento, con una suscripción.
    Watch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Tcp,
    Udp,
}

/// El destino de `--to`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pub addr: IpAddr,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WhyArgs {
    pub mode: WhyMode,
    pub program: Option<OsString>,
    pub to: Option<Target>,
    pub protocol: Option<Protocol>,
    pub details: bool,
    pub json: bool,
    pub state: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatusArgs {
    pub state: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogArgs {
    pub program: Option<OsString>,
    pub json: bool,
}

/// Un error de uso. Lo que escribió el usuario va tal cual; se redacta en `texts/usage.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UsageError {
    UnknownCommand(String),
    /// Con sus dos guiones.
    UnknownOption(String),
    /// Con un solo guion: puede ser un programa que se llama así.
    UnknownShortOption(String),
    /// A la opción le falta el valor, o está vacío.
    MissingValue {
        option: String,
        needs: Needs,
    },
    /// La opción no lleva valor y se le dio uno.
    UnexpectedValue {
        option: String,
    },
    /// Lo que se dio a `--to` no es una IP.
    BadAddress(String),
    /// Dos opciones que no van juntas.
    Exclusive(&'static str, &'static str),
    /// Un segundo programa.
    ExtraProgram(String),
    MissingProgram,
    /// `--last` o `--watch` con `--state`.
    EventsFromCopy {
        option: &'static str,
    },
    /// `--last` o `--watch` con `--to`, `--tcp` o `--udp`.
    EventsWithTarget {
        option: &'static str,
    },
    /// `status` con un programa.
    StatusWithProgram(String),
    /// Una opción de `why` con `status`.
    NotForStatus {
        option: &'static str,
    },
    /// `service` sin decir qué, o con otra cosa.
    ServiceAction,
    /// Algo de más detrás de `service install` o `service uninstall`.
    NotForService(String),
    /// Una opción que no vale con `log`.
    NotForLog {
        option: &'static str,
    },
}

/// El valor que necesita una opción.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Needs {
    Address,
    CopyPath,
}

/// Todo lo que puede aparecer, antes de saber qué orden es.
#[derive(Default)]
struct Raw {
    help: bool,
    version: bool,
    last: bool,
    watch: bool,
    details: bool,
    json: bool,
    protocol: Option<Protocol>,
    to: Option<Target>,
    state: Option<PathBuf>,
    positional: Vec<OsString>,
}

/// Analiza los argumentos (sin el nombre del programa).
pub(crate) fn parse(args: &[OsString]) -> Result<Command, UsageError> {
    let raw = scan(args)?;
    if raw.help {
        return Ok(Command::Help);
    }
    if raw.version {
        return Ok(Command::Version);
    }
    let mut positional = raw.positional.iter();
    let Some(command) = positional.next() else {
        return Ok(Command::Help);
    };
    let rest: Vec<OsString> = positional.cloned().collect();
    match command.to_str() {
        Some("why") => why(raw.clone_flags(), rest),
        Some("status") => status(&raw, &rest),
        Some("log") => log(&raw, rest),
        Some("service") => service(&raw, &rest),
        Some("help") => Ok(Command::Help),
        Some("version") => Ok(Command::Version),
        _ => Err(UsageError::UnknownCommand(
            command.to_string_lossy().into_owned(),
        )),
    }
}

impl Raw {
    fn clone_flags(&self) -> Self {
        Self {
            help: self.help,
            version: self.version,
            last: self.last,
            watch: self.watch,
            details: self.details,
            json: self.json,
            protocol: self.protocol,
            to: self.to,
            state: self.state.clone(),
            positional: Vec::new(),
        }
    }
}

/// Recorre los argumentos y separa opciones y posicionales.
fn scan(args: &[OsString]) -> Result<Raw, UsageError> {
    let mut raw = Raw::default();
    let mut iter = args.iter();
    let mut only_positional = false;
    while let Some(arg) = iter.next() {
        if only_positional {
            raw.positional.push(arg.clone());
            continue;
        }
        // Una ruta con caracteres que no son Unicode solo puede ser el programa.
        let Some(text) = arg.to_str() else {
            raw.positional.push(arg.clone());
            continue;
        };
        if text == "--" {
            only_positional = true;
            continue;
        }
        if let Some(long) = text.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (long, None),
            };
            let option = || format!("--{name}");
            let mut value = |needs: Needs| -> Result<OsString, UsageError> {
                match inline {
                    Some(v) => Some(OsString::from(v)),
                    None => iter.next().cloned(),
                }
                .filter(|v| !v.is_empty())
                .ok_or_else(|| UsageError::MissingValue {
                    option: option(),
                    needs,
                })
            };
            let flag = |set: &mut bool| -> Result<(), UsageError> {
                if inline.is_some() {
                    return Err(UsageError::UnexpectedValue { option: option() });
                }
                *set = true;
                Ok(())
            };
            match name {
                "help" => flag(&mut raw.help)?,
                "version" => flag(&mut raw.version)?,
                "last" => flag(&mut raw.last)?,
                "watch" => flag(&mut raw.watch)?,
                "details" => flag(&mut raw.details)?,
                "json" => flag(&mut raw.json)?,
                "tcp" | "udp" => {
                    let mut set = false;
                    flag(&mut set)?;
                    let protocol = if name == "tcp" {
                        Protocol::Tcp
                    } else {
                        Protocol::Udp
                    };
                    if raw.protocol.is_some_and(|p| p != protocol) {
                        return Err(UsageError::Exclusive("--tcp", "--udp"));
                    }
                    raw.protocol = Some(protocol);
                }
                "to" => {
                    let text = value(Needs::Address)?;
                    raw.to = Some(parse_target(&text.to_string_lossy())?);
                }
                "state" => {
                    let path = value(Needs::CopyPath)?;
                    raw.state = Some(PathBuf::from(path));
                }
                _ => return Err(UsageError::UnknownOption(option())),
            }
        } else if matches!(text, "-h" | "-?" | "/?") {
            raw.help = true;
        } else if text == "-V" {
            raw.version = true;
        } else if text.len() > 1 && text.starts_with('-') {
            return Err(UsageError::UnknownShortOption(text.to_owned()));
        } else {
            raw.positional.push(arg.clone());
        }
    }
    Ok(raw)
}

/// `192.0.2.1`, `192.0.2.1:443`, `2001:db8::1` o `[2001:db8::1]:443`.
fn parse_target(text: &str) -> Result<Target, UsageError> {
    let text = text.trim();
    if let Ok(socket) = text.parse::<SocketAddr>() {
        return Ok(Target {
            addr: socket.ip(),
            port: Some(socket.port()),
        });
    }
    let bare = text
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(text);
    if let Ok(addr) = bare.parse::<IpAddr>() {
        return Ok(Target { addr, port: None });
    }
    Err(UsageError::BadAddress(text.to_owned()))
}

fn why(raw: Raw, rest: Vec<OsString>) -> Result<Command, UsageError> {
    let mut rest = rest.into_iter();
    let program = rest.next();
    if let Some(extra) = rest.next() {
        return Err(UsageError::ExtraProgram(
            extra.to_string_lossy().into_owned(),
        ));
    }
    let mode = match (raw.last, raw.watch) {
        (true, true) => return Err(UsageError::Exclusive("--last", "--watch")),
        (true, false) => WhyMode::Last,
        (false, true) => WhyMode::Watch,
        (false, false) => WhyMode::Program,
    };
    if mode == WhyMode::Program && program.is_none() {
        return Err(UsageError::MissingProgram);
    }
    if mode != WhyMode::Program {
        let option = if mode == WhyMode::Last {
            "--last"
        } else {
            "--watch"
        };
        if raw.state.is_some() {
            return Err(UsageError::EventsFromCopy { option });
        }
        if raw.to.is_some() || raw.protocol.is_some() {
            return Err(UsageError::EventsWithTarget { option });
        }
    }
    Ok(Command::Why(WhyArgs {
        mode,
        program,
        to: raw.to,
        protocol: raw.protocol,
        details: raw.details,
        json: raw.json,
        state: raw.state,
    }))
}

impl Raw {
    /// La primera opción que solo vale con `why`.
    fn only_for_why(&self) -> Option<&'static str> {
        [
            (self.last, "--last"),
            (self.watch, "--watch"),
            (self.details, "--details"),
            (self.to.is_some(), "--to"),
            (self.protocol == Some(Protocol::Tcp), "--tcp"),
            (self.protocol == Some(Protocol::Udp), "--udp"),
        ]
        .into_iter()
        .find_map(|(set, option)| set.then_some(option))
    }
}

fn service(raw: &Raw, rest: &[OsString]) -> Result<Command, UsageError> {
    let (action, extra) = match rest {
        [action, extra @ ..] => (action.to_str(), extra),
        [] => (None, rest),
    };
    let action = match action {
        Some("install") => ServiceAction::Install,
        Some("uninstall") => ServiceAction::Uninstall,
        _ => return Err(UsageError::ServiceAction),
    };
    let option = raw
        .only_for_why()
        .or(raw.json.then_some("--json"))
        .or(raw.state.is_some().then_some("--state"));
    let extra = extra.first().map(|extra| extra.to_string_lossy());
    match extra.or(option.map(Into::into)) {
        Some(extra) => Err(UsageError::NotForService(extra.into_owned())),
        None => Ok(Command::Service(action)),
    }
}

fn log(raw: &Raw, rest: Vec<OsString>) -> Result<Command, UsageError> {
    let mut rest = rest.into_iter();
    let program = rest.next();
    if let Some(extra) = rest.next() {
        return Err(UsageError::ExtraProgram(
            extra.to_string_lossy().into_owned(),
        ));
    }
    let option = raw
        .only_for_why()
        .or(raw.state.is_some().then_some("--state"));
    match option {
        Some(option) => Err(UsageError::NotForLog { option }),
        None => Ok(Command::Log(LogArgs {
            program,
            json: raw.json,
        })),
    }
}

fn status(raw: &Raw, rest: &[OsString]) -> Result<Command, UsageError> {
    if let Some(extra) = rest.first() {
        return Err(UsageError::StatusWithProgram(
            extra.to_string_lossy().into_owned(),
        ));
    }
    if let Some(option) = raw.only_for_why() {
        return Err(UsageError::NotForStatus { option });
    }
    Ok(Command::Status(StatusArgs {
        state: raw.state.clone(),
        json: raw.json,
    }))
}

#[cfg(test)]
mod tests {
    use rewall_model::Lang;

    use super::*;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    fn why_args(list: &[&str]) -> WhyArgs {
        match parse(&args(list)) {
            Ok(Command::Why(a)) => a,
            other => panic!("{list:?}: {other:?}"),
        }
    }

    fn error(list: &[&str]) -> String {
        match parse(&args(list)) {
            Err(error) => error.text(Lang::Es),
            other => panic!("{list:?} debería fallar: {other:?}"),
        }
    }

    #[test]
    fn why_con_todas_las_opciones_en_cualquier_orden() {
        let a = why_args(&[
            "why",
            "--to",
            "192.0.2.1:443",
            "java",
            "--udp",
            "--details",
            "--json",
            "--state=C:\\copia\\state.xml",
        ]);
        assert_eq!(a.mode, WhyMode::Program);
        assert_eq!(a.program, Some(OsString::from("java")));
        assert_eq!(
            a.to,
            Some(Target {
                addr: "192.0.2.1".parse().unwrap(),
                port: Some(443)
            })
        );
        assert_eq!(a.protocol, Some(Protocol::Udp));
        assert!(a.details && a.json);
        assert_eq!(a.state, Some(PathBuf::from(r"C:\copia\state.xml")));
    }

    #[test]
    fn destinos_ipv4_e_ipv6_con_y_sin_puerto() {
        for (text, addr, port) in [
            ("192.0.2.1", "192.0.2.1", None),
            ("192.0.2.1:53", "192.0.2.1", Some(53)),
            ("2001:db8::1", "2001:db8::1", None),
            ("[2001:db8::1]", "2001:db8::1", None),
            ("[2001:db8::1]:443", "2001:db8::1", Some(443)),
        ] {
            let target = parse_target(text).expect(text);
            assert_eq!(target.addr, addr.parse::<IpAddr>().unwrap(), "{text}");
            assert_eq!(target.port, port, "{text}");
        }
        assert!(error(&["why", "x", "--to", "example.com"]).contains("no resuelve nombres"));
        assert!(error(&["why", "x", "--to"]).contains("necesita una IP"));
        assert!(error(&["why", "x", "--to="]).contains("necesita una IP"));
    }

    #[test]
    fn last_y_watch_con_y_sin_programa() {
        assert_eq!(why_args(&["why", "--last"]).mode, WhyMode::Last);
        let a = why_args(&["why", "--watch", "chrome.exe", "--json"]);
        assert_eq!(a.mode, WhyMode::Watch);
        assert_eq!(a.program, Some(OsString::from("chrome.exe")));
    }

    #[test]
    fn combinaciones_que_no_valen() {
        assert!(error(&["why"]).contains("falta el programa"));
        assert!(error(&["why", "--last", "--watch"]).contains("no van juntos"));
        assert!(error(&["why", "x", "--tcp", "--udp"]).contains("no van juntos"));
        assert!(error(&["why", "--last", "--state", "s.xml"]).contains("no admite --state"));
        assert!(error(&["why", "--watch", "--to", "192.0.2.1"]).contains("--to"));
        assert!(error(&["why", "a", "b"]).contains("sobra «b»"));
        assert!(error(&["why", "x", "--json=1"]).contains("no lleva valor"));
        assert!(error(&["why", "x", "--state"]).contains("necesita la ruta"));
        assert!(error(&["why", "x", "--nada"]).contains("opción desconocida: --nada"));
        assert!(error(&["why", "-x"]).contains("después de --"));
        assert!(error(&["status", "java"]).contains("no lleva programa"));
        assert!(error(&["status", "--details"]).contains("es para why"));
        assert!(error(&["borrar"]).contains("orden desconocida"));
    }

    #[test]
    fn service_solo_instala_o_quita() {
        let service = |list: &[&str]| parse(&args(list));
        assert_eq!(
            service(&["service", "install"]),
            Ok(Command::Service(ServiceAction::Install))
        );
        assert_eq!(
            service(&["service", "uninstall"]),
            Ok(Command::Service(ServiceAction::Uninstall))
        );
        assert_eq!(service(&["service", "--help"]), Ok(Command::Help));
        for bad in [&["service"][..], &["service", "start"], &["service", ""]] {
            assert!(error(bad).contains("rewall service install"), "{bad:?}");
        }
        assert!(error(&["service", "install", "x"]).contains("«x»"));
        assert!(error(&["service", "uninstall", "--json"]).contains("«--json»"));
        assert!(error(&["service", "install", "--state", "s.xml"]).contains("«--state»"));
        assert!(error(&["service", "install", "--watch"]).contains("«--watch»"));
    }

    #[test]
    fn ayuda_version_y_programa_tras_dos_guiones() {
        assert_eq!(parse(&args(&[])), Ok(Command::Help));
        assert_eq!(parse(&args(&["--help"])), Ok(Command::Help));
        assert_eq!(parse(&args(&["why", "-h"])), Ok(Command::Help));
        assert_eq!(parse(&args(&["help"])), Ok(Command::Help));
        assert_eq!(parse(&args(&["--version"])), Ok(Command::Version));
        assert_eq!(
            why_args(&["why", "--", "-raro.exe"]).program,
            Some(OsString::from("-raro.exe"))
        );
        assert_eq!(
            parse(&args(&["status", "--state", "s.xml", "--json"])),
            Ok(Command::Status(StatusArgs {
                state: Some(PathBuf::from("s.xml")),
                json: true
            }))
        );
    }
}
