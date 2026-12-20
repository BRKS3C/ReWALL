//! Los argumentos de `rewall`, con un analizador hecho a mano: la gramática es pequeña, los
//! mensajes salen en español y no añade dependencias ni tamaño (`PLANS.md`, "Decisiones
//! tomadas": `clap` sumaba unos 450 KiB al binario y sus mensajes están en inglés).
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

/// Un error de uso, con el mensaje para el usuario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UsageError(pub String);

fn usage(text: impl Into<String>) -> UsageError {
    UsageError(text.into())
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
        Some("help") => Ok(Command::Help),
        Some("version") => Ok(Command::Version),
        _ => Err(usage(format!(
            "orden desconocida: «{}». Las órdenes son why y status",
            command.to_string_lossy()
        ))),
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
            let mut value = |what: &str| -> Result<OsString, UsageError> {
                match inline {
                    Some(v) if !v.is_empty() => Ok(OsString::from(v)),
                    Some(_) => Err(usage(format!("--{name} necesita {what}"))),
                    None => iter
                        .next()
                        .cloned()
                        .ok_or_else(|| usage(format!("--{name} necesita {what}"))),
                }
            };
            let flag = |set: &mut bool| -> Result<(), UsageError> {
                if inline.is_some() {
                    return Err(usage(format!("--{name} no lleva valor")));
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
                        return Err(usage("--tcp y --udp no van juntos: elige uno"));
                    }
                    raw.protocol = Some(protocol);
                }
                "to" => {
                    let text = value("una IP, con o sin puerto")?;
                    raw.to = Some(parse_target(&text.to_string_lossy())?);
                }
                "state" => {
                    let path = value("la ruta de una copia de netsh wfp show state")?;
                    raw.state = Some(PathBuf::from(path));
                }
                _ => return Err(usage(format!("opción desconocida: --{name}"))),
            }
        } else if matches!(text, "-h" | "-?" | "/?") {
            raw.help = true;
        } else if text == "-V" {
            raw.version = true;
        } else if text.len() > 1 && text.starts_with('-') {
            return Err(usage(format!(
                "opción desconocida: {text}. Si es el nombre del programa, ponlo después de --"
            )));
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
    Err(usage(format!(
        "--to necesita una IP, con o sin puerto (192.0.2.1, 192.0.2.1:443 o \
         [2001:db8::1]:443), y no «{text}». ReWALL no resuelve nombres: no consulta la red"
    )))
}

fn why(raw: Raw, rest: Vec<OsString>) -> Result<Command, UsageError> {
    let mut rest = rest.into_iter();
    let program = rest.next();
    if let Some(extra) = rest.next() {
        return Err(usage(format!(
            "sobra «{}»: why explica un programa cada vez. Si su ruta tiene espacios, ponla \
             entre comillas",
            extra.to_string_lossy()
        )));
    }
    let mode = match (raw.last, raw.watch) {
        (true, true) => return Err(usage("--last y --watch no van juntos: elige uno")),
        (true, false) => WhyMode::Last,
        (false, true) => WhyMode::Watch,
        (false, false) => WhyMode::Program,
    };
    if mode == WhyMode::Program && program.is_none() {
        return Err(usage(
            "falta el programa: rewall why <programa>, rewall why --last o rewall why --watch",
        ));
    }
    if mode != WhyMode::Program {
        let option = if mode == WhyMode::Last {
            "--last"
        } else {
            "--watch"
        };
        if raw.state.is_some() {
            return Err(usage(format!(
                "{option} lee los eventos de este PC y no admite --state: una copia de netsh no \
                 trae descartes"
            )));
        }
        if raw.to.is_some() || raw.protocol.is_some() {
            return Err(usage(format!(
                "--to, --tcp y --udp son para rewall why <programa>, no para {option}: los \
                 descartes ya dicen su conexión"
            )));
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

fn status(raw: &Raw, rest: &[OsString]) -> Result<Command, UsageError> {
    if let Some(extra) = rest.first() {
        return Err(usage(format!(
            "status no lleva programa (sobra «{}»)",
            extra.to_string_lossy()
        )));
    }
    let misplaced = [
        (raw.last, "--last"),
        (raw.watch, "--watch"),
        (raw.details, "--details"),
        (raw.to.is_some(), "--to"),
        (raw.protocol == Some(Protocol::Tcp), "--tcp"),
        (raw.protocol == Some(Protocol::Udp), "--udp"),
    ];
    if let Some((_, option)) = misplaced.iter().find(|(set, _)| *set) {
        return Err(usage(format!("{option} es para why, no para status")));
    }
    Ok(Command::Status(StatusArgs {
        state: raw.state.clone(),
        json: raw.json,
    }))
}

#[cfg(test)]
mod tests {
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
            Err(UsageError(text)) => text,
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
