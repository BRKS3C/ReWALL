//! Recorre los textos que ve el usuario **en el código fuente** (R42, D9; prompt 19): así, un texto
//! nuevo pasa por aquí sin que nadie tenga que apuntarlo en una lista.
//!
//! Un texto con sus dos idiomas es una llamada a `lang.pick("…", "…")`, a `tr!(lang, "…", "…")` o a
//! un atajo suyo, `fixed("…", "…")`. En vez de un texto puede haber dos, `if … { "…" } else { "…" }`
//! (el singular y el plural). De cada pareja se comprueba que:
//!
//! - el inglés no es igual que el español, salvo en [`SAME_IN_BOTH`];
//! - el inglés no lleva nada en español, ni letras ni palabras;
//! - los dos llevan los mismos valores (`{name}`).
//!
//! Y de lo que enseña textos ([`USER_FACING`]), que no queda ninguno en español suelto, fuera de una
//! pareja: saldría así también con Windows en inglés.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Los textos que son iguales en los dos idiomas, con su motivo.
const SAME_IN_BOTH: &[(&str, &str)] = &[("antivirus", "se escribe igual en los dos idiomas")];

/// Lo que redacta textos para el usuario: ahí no puede haber español fuera de una pareja.
const USER_FACING: &[&str] = &[
    "rewall-cli/src/",
    "rewall-diag/src/json.rs",
    "rewall-diag/src/render",
    "rewall-diag/src/status.rs",
    "rewall-diag/src/texts",
    "rewall-ipc/src/",
    "rewall-model/src/folder_problem.rs",
    "rewall-model/src/lang.rs",
    "rewall-model/src/probe_error.rs",
    "rewall-model/src/wfp_reason.rs",
    "rewall-netsh/src/",
    "rewall-service/src/",
    "rewall-sys/src/pipe/error.rs",
    "rewall-sys/src/service/error.rs",
    "rewall-sys/src/wfp/mod.rs",
    "rewall-ui/src/",
];

/// Palabras que solo salen en un texto en español, además de las que llevan tilde o eñe.
const SPANISH: &[&str] = &[
    "acceso",
    "bloqueo",
    "borrar",
    "clave",
    "con",
    "copia",
    "de",
    "del",
    "descarte",
    "descartes",
    "el",
    "en",
    "este",
    "esta",
    "eventos",
    "falta",
    "filtro",
    "filtros",
    "hay",
    "la",
    "las",
    "le",
    "lo",
    "los",
    "nada",
    "ninguno",
    "para",
    "peso",
    "por",
    "programa",
    "programas",
    "proveedor",
    "proveedores",
    "que",
    "regla",
    "reglas",
    "ruido",
    "ruta",
    "servicio",
    "si",
    "sin",
    "son",
    "su",
    "subcapa",
    "subcapas",
    "sus",
    "un",
    "una",
    "y",
    "ya",
];

/// Un trozo de código: lo justo para encontrar los textos y a quién se los pasan.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Text(String),
    Word(String),
    Sign(char),
}

/// Parte el código en trozos, sin comentarios y con los textos ya leídos (sin barras de escape). Se
/// para donde empiezan los tests del archivo.
fn tokens(source: &str) -> Vec<(Token, usize)> {
    let code = source
        .find("#[cfg(test)]\nmod tests")
        .map_or(source, |at| &source[..at]);
    let chars: Vec<char> = code.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    let (mut out, mut i, mut line) = (Vec::new(), 0, 1);
    while i < chars.len() {
        let c = chars[i];
        let start = line;
        if c == '\n' {
            line += 1;
            i += 1;
        } else if c == '/' && at(i + 1) == '/' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == 'r' && (at(i + 1) == '"' || (at(i + 1) == '#' && at(i + 2) == '"')) {
            let hashes = usize::from(at(i + 1) == '#');
            i += 2 + hashes;
            let mut text = String::new();
            while i < chars.len() && !(chars[i] == '"' && (hashes == 0 || at(i + 1) == '#')) {
                line += usize::from(chars[i] == '\n');
                text.push(chars[i]);
                i += 1;
            }
            i += 1 + hashes;
            out.push((Token::Text(text), start));
        } else if c == '"' {
            i += 1;
            let mut text = String::new();
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    i += 1;
                    match at(i) {
                        '\n' => {
                            // Sigue en la línea de abajo, sin su sangría.
                            while at(i).is_whitespace() {
                                line += usize::from(at(i) == '\n');
                                i += 1;
                            }
                            continue;
                        }
                        'n' => text.push('\n'),
                        other => text.push(other),
                    }
                } else {
                    line += usize::from(chars[i] == '\n');
                    text.push(chars[i]);
                }
                i += 1;
            }
            i += 1;
            out.push((Token::Text(text), start));
        } else if c == '\'' {
            // Un carácter ('a', '\n', '\u{…}') o una vida ('a sin cierre).
            if at(i + 1) == '\\' {
                i += 3;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
                i += 1;
            } else if at(i + 2) == '\'' {
                i += 3;
            } else {
                i += 1;
            }
        } else if c.is_alphanumeric() || c == '_' {
            let mut word = String::new();
            while at(i).is_alphanumeric() || at(i) == '_' {
                word.push(at(i));
                i += 1;
            }
            out.push((Token::Word(word), start));
        } else {
            if !c.is_whitespace() {
                out.push((Token::Sign(c), start));
            }
            i += 1;
        }
    }
    out
}

/// Un texto con sus dos idiomas, y dónde está.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pair {
    es: String,
    en: String,
    place: String,
}

/// Lo que hay en un archivo: las parejas, los textos sueltos y las llamadas que no se entienden.
#[derive(Debug, Default)]
struct Found {
    pairs: Vec<Pair>,
    loose: Vec<(String, String)>,
    unreadable: Vec<String>,
}

fn find(source: &str, name: &str, found: &mut Found) {
    let tokens = tokens(source);
    let mut paired = BTreeSet::new();
    // `fixed` solo es el atajo donde se define: en otros sitios es otra función.
    let has_shortcut = tokens
        .windows(2)
        .any(|w| w[0].0 == Token::Word("let".into()) && w[1].0 == Token::Word("fixed".into()));
    for (i, (token, line)) in tokens.iter().enumerate() {
        let Token::Word(word) = token else { continue };
        let next = |n: usize| tokens.get(i + n).map(|(t, _)| t);
        let open = match (word.as_str(), next(1), next(2)) {
            ("pick", Some(Token::Sign('(')), _) => i + 1,
            ("fixed", Some(Token::Sign('(')), _) if has_shortcut => i + 1,
            ("tr", Some(Token::Sign('!')), Some(Token::Sign('('))) => i + 2,
            _ => continue,
        };
        // Los argumentos: lo que hay entre comas, hasta el paréntesis que cierra.
        let (mut args, mut depth) = (vec![Vec::new()], 0);
        for (j, (t, _)) in tokens.iter().enumerate().skip(open) {
            match t {
                Token::Sign('(' | '[' | '{') => depth += 1,
                Token::Sign(')' | ']' | '}') => depth -= 1,
                _ => {}
            }
            match t {
                _ if depth == 0 => break,
                Token::Sign(',') if depth == 1 => args.push(Vec::new()),
                _ if j == open => {}
                _ => args.last_mut().expect("hay uno").push(j),
            }
        }
        args.retain(|a| !a.is_empty());
        let place = format!("{name}:{line}");
        // Los textos de un argumento: uno, o los dos de un `if`. Ninguno si es otra cosa.
        let texts = |arg: Option<&Vec<usize>>| -> Vec<(usize, String)> {
            let arg = arg.map_or(&[][..], Vec::as_slice);
            let is_if = arg.first().map(|&j| &tokens[j].0) == Some(&Token::Word("if".into()));
            if arg.len() != 1 && !is_if {
                return Vec::new();
            }
            arg.iter()
                .filter_map(|&j| match &tokens[j].0 {
                    Token::Text(text) => Some((j, text.clone())),
                    _ => None,
                })
                .collect()
        };
        let es = texts(args.len().checked_sub(2).and_then(|n| args.get(n)));
        let en = texts(args.last());
        match (es.len(), en.len()) {
            // Si uno de los dos idiomas tiene un solo texto, vale para los del otro.
            (n @ 1.., m @ 1..) if n == m || n == 1 || m == 1 => {
                for i in 0..n.max(m) {
                    let ((a, es), (b, en)) = (&es[i.min(n - 1)], &en[i.min(m - 1)]);
                    paired.extend([*a, *b]);
                    found.pairs.push(Pair {
                        es: es.clone(),
                        en: en.clone(),
                        place: place.clone(),
                    });
                }
            }
            // El atajo `fixed`, que solo pasa lo que recibe.
            _ if matches!(
                (next(2), next(3), next(4)),
                (Some(Token::Word(es)), Some(Token::Sign(',')), Some(Token::Word(en)))
                    if es == "es" && en == "en"
            ) => {}
            _ => found.unreadable.push(place),
        }
    }
    for (i, (token, line)) in tokens.iter().enumerate() {
        if let Token::Text(text) = token
            && !paired.contains(&i)
        {
            found.loose.push((text.clone(), format!("{name}:{line}")));
        }
    }
}

/// Los archivos `.rs` de los crates, sin los de tests.
fn sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("se lee la carpeta") {
            let path = entry.expect("se lee la entrada").path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if path.is_dir() && name != "tests" {
                walk(&path, out);
            } else if name.ends_with(".rs") && name != "tests.rs" && name != "test_support.rs" {
                out.push(path);
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\crates");
    let mut files = Vec::new();
    for entry in fs::read_dir(&crates).expect("se lee crates/") {
        let src = entry.expect("se lee la entrada").path().join("src");
        walk(&src, &mut files);
    }
    files.sort();
    files
        .iter()
        .map(|file| {
            let name = file.strip_prefix(&crates).expect("está en crates/");
            (
                name.to_string_lossy().replace('\\', "/"),
                fs::read_to_string(file).expect("se lee el archivo"),
            )
        })
        .collect()
}

fn all() -> Found {
    let mut found = Found::default();
    for (name, source) in sources() {
        find(&source, &name, &mut found);
    }
    found
}

/// La primera señal de que un texto está en español: una letra, un signo o una palabra. No se miran
/// los valores (`{name}`), que son nombres del código.
fn spanish_in(text: &str) -> Option<String> {
    let mut own = String::new();
    let mut depth = 0;
    for c in text.chars() {
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ if depth == 0 => own.push(c),
            _ => {}
        }
    }
    if let Some(c) = own.chars().find(|c| "áéíóúüñÁÉÍÓÚÜÑ¿¡«»".contains(*c)) {
        return Some(c.to_string());
    }
    own.split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_' && c != '.')
        .map(|w| w.trim_matches(['.', '-']).to_lowercase())
        .find(|w| SPANISH.contains(&w.as_str()))
}

/// Los valores de un texto, sin su formato: `{code}` y `{code:08X}` son el mismo.
fn values(text: &str) -> BTreeSet<String> {
    text.replace("{{", "")
        .split('{')
        .skip(1)
        .filter_map(|rest| rest.split(['}', ':']).next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn todos_los_textos_se_leen_del_codigo() {
    let found = all();
    assert_eq!(
        found.unreadable, [""; 0],
        "pick, fixed y tr! llevan los dos textos escritos en la llamada"
    );
    // Los de estos sitios seguro que están: si no salen, el lector no ve lo que tiene que ver.
    for part in [
        "Códigos de salida:",
        "rewall necesita una consola de administrador",
        "falta el programa",
        "Empates de peso",
        "Qué se puede hacer",
        "acceso denegado: hace falta ser administrador",
        "la raíz es <{found}> y no <wfpstate>",
    ] {
        assert!(
            found.pairs.iter().any(|p| p.es.contains(part)),
            "no se encuentra «{part}»"
        );
    }
}

#[test]
fn ningun_texto_en_ingles_es_igual_que_el_espanol_sin_un_motivo() {
    let found = all();
    let same: BTreeSet<&str> = found
        .pairs
        .iter()
        .filter(|p| p.es == p.en)
        .map(|p| p.es.as_str())
        .collect();
    let allowed: BTreeSet<&str> = SAME_IN_BOTH.iter().map(|(text, _)| *text).collect();
    let without_reason: Vec<&Pair> = found
        .pairs
        .iter()
        .filter(|p| p.es == p.en && !allowed.contains(p.es.as_str()))
        .collect();
    assert!(
        without_reason.is_empty(),
        "sin traducir: {without_reason:#?}"
    );
    // Una excepción que ya no hace falta se quita.
    assert_eq!(same, allowed, "excepciones que sobran");
}

#[test]
fn el_ingles_no_lleva_nada_en_espanol_y_lleva_los_mismos_valores() {
    let mut wrong = Vec::new();
    for pair in all().pairs {
        if let Some(sign) = spanish_in(&pair.en) {
            wrong.push(format!("{}: «{sign}» en «{}»", pair.place, pair.en));
        }
        let (es, en) = (values(&pair.es), values(&pair.en));
        if es != en {
            wrong.push(format!(
                "{}: {es:?} en español y {en:?} en inglés",
                pair.place
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn no_queda_ningun_texto_en_espanol_fuera_de_una_pareja() {
    let loose: Vec<String> = all()
        .loose
        .into_iter()
        .filter(|(_, place)| USER_FACING.iter().any(|part| place.starts_with(part)))
        .filter_map(|(text, place)| {
            spanish_in(&text).map(|sign| format!("{place}: «{sign}» en «{text}»"))
        })
        .collect();
    assert!(loose.is_empty(), "{loose:#?}");
}

/// El lector, con un código que tiene de todo.
#[test]
fn el_lector_encuentra_las_parejas_y_lo_que_queda_suelto() {
    let source = r##"
        // lang.pick("en un comentario", "in a comment")
        fn a<'a>(lang: Lang, c: char) -> String {
            if c == '"' || c == '\'' { return "suelto, sin pareja".into(); }
            let one = lang.pick("uno \"dos\" \
                                 tres", "one");
            let same = lang.pick(
                "igual",
                "igual",
            );
            let raw = lang.pick(r"C:\ruta", r#"C:\path"#);
            let fixed = |es: &str, en: &str| lang.pick(es, en).to_owned();
            fixed("fijo", "fixed");
            lang.pick(ES, EN);
            lang.pick(if n == 1 { "daría" } else { "darían" }, "would");
            tr!(lang, "{n} filtros", "{x} filters")
        }
        #[cfg(test)]
mod tests { fn b() { lang.pick("de un test", "from a test"); } }
    "##;
    let mut found = Found::default();
    find(source, "x.rs", &mut found);
    let pairs: Vec<(&str, &str)> = found
        .pairs
        .iter()
        .map(|p| (p.es.as_str(), p.en.as_str()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("uno \"dos\" tres", "one"),
            ("igual", "igual"),
            (r"C:\ruta", r"C:\path"),
            ("fijo", "fixed"),
            ("daría", "would"),
            ("darían", "would"),
            ("{n} filtros", "{x} filters"),
        ]
    );
    assert_eq!(found.pairs[1].place, "x.rs:7");
    assert_eq!(found.unreadable, ["x.rs:14"]);
    assert_eq!(
        found.loose,
        [("suelto, sin pareja".to_owned(), "x.rs:4".to_owned())]
    );
    // Sin definir el atajo, `fixed` es otra función.
    let mut other = Found::default();
    find(r#"fixed(b, "uno");"#, "y.rs", &mut other);
    assert!(other.pairs.is_empty() && other.unreadable.is_empty());
    assert_eq!(spanish_in("suelto, sin pareja").as_deref(), Some("sin"));
    assert_eq!(spanish_in("one {de} filter (WFP)"), None);
    assert_ne!(values("{n} filtros"), values("{x} filters"));
    assert_eq!(values("0x{code:08X}"), values("{code}"));
}
