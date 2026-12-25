//! Un [`Diagnosis`] como texto para el usuario (como el ejemplo de `PLANS.md`, "Salida"), en el
//! idioma que pida quien lo enseña.
//!
//! El texto tiene que poder leerlo alguien que no sabe qué es WFP: dice qué programa es, qué
//! lo bloquea y por qué gana, con los nombres exactos entre comillas, y qué se puede hacer.
//!
//! Aquí se decide qué filas salen y cómo se colocan; las frases están en `texts.rs`.

use std::collections::HashMap;
use std::fmt::Write as _;

use rewall_model::{Direction, Lang};

use crate::diagnosis::{Case, Diagnosis, IdentityStatus, LayerSimulation, Verdict};
use crate::text::display_text;
use crate::texts::{Label, notes, summary};

mod details;
use details::details;

/// Ancho de la columna de etiquetas, sin la sangría.
pub(crate) const LABEL_WIDTH: usize = 12;
/// Entre la etiqueta y el valor: dos espacios, para que "Por qué gana" no se lea de corrido
/// con lo que sigue.
const GAP: &str = "  ";
/// Sangría de las filas.
const INDENT: &str = "  ";
/// Ancho total del texto.
const TEXT_WIDTH: usize = 76;

/// Opciones del texto de [`render_text_with`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextOptions {
    /// Añade la sección "Detalles": claves, identificadores, pesos, las pruebas del dueño una
    /// a una y, sin evento, lo que decide cada subcapa.
    pub details: bool,
    /// La orden que enseña los detalles (`rewall why java --details`): se ofrece como lo último
    /// de "Qué se puede hacer" si no van ya en el texto.
    pub details_command: Option<String>,
    /// Notas de quien lo enseña (de dónde salió el programa, que es una copia…), ya en su idioma.
    /// Van detrás de las del diagnóstico.
    pub extra_notes: Vec<String>,
}

/// El diagnóstico como texto en el idioma `lang`, terminado en salto de línea. Los textos de
/// fuera (nombres de filtros, rutas…) salen sin caracteres de control ni de dirección
/// ([`crate::display_text`]).
pub fn render_text(diagnosis: &Diagnosis, lang: Lang) -> String {
    render_text_with(diagnosis, lang, &TextOptions::default())
}

/// Como [`render_text`], con opciones: los detalles, la orden que los enseña y más notas.
pub fn render_text_with(diagnosis: &Diagnosis, lang: Lang, options: &TextOptions) -> String {
    let explanation = explanation(diagnosis, lang, options);
    let mut out = String::new();
    // El titular lleva el nombre que dice tener el programa: se parte como lo demás.
    for (i, line) in wrap(&explanation.headline, TEXT_WIDTH - INDENT.len())
        .into_iter()
        .enumerate()
    {
        let indent = if i == 0 { "" } else { INDENT };
        let _ = writeln!(out, "{indent}{line}");
    }
    if let Some(actions) = &explanation.actions {
        out.push('\n');
        for (label, values) in &explanation.rows {
            put_row(&mut out, label, values);
        }
        heading(&mut out, summary::what_to_do_heading(lang));
        for (i, text) in actions.items.iter().enumerate() {
            let marker = if actions.numbered {
                format!("{}.", i + 1)
            } else {
                "-".to_owned()
            };
            list_item(&mut out, &marker, text);
        }
    }
    if !explanation.notes.is_empty() {
        heading(&mut out, summary::notes_heading(lang));
        for note in &explanation.notes {
            list_item(&mut out, "-", note);
        }
    }
    if let Some(details) = &explanation.details {
        out.push_str(details);
    }
    out
}

/// La explicación troceada: lo mismo que dice [`render_text_with`], sin colocar, para quien lo
/// dibuja (la ventana). Los textos ya van limpios ([`crate::display_text`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Explanation {
    /// El titular (`java.exe no tiene internet.`), o que no hay nada que explicar.
    pub headline: String,
    /// Las filas, con su etiqueta. Cada valor es un párrafo.
    pub rows: Vec<(String, Vec<String>)>,
    /// `None` si no hay nada que explicar.
    pub actions: Option<Actions>,
    pub notes: Vec<String>,
    /// La sección "Detalles", tal como la pinta la consola.
    pub details: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Actions {
    /// Se numeran: son órdenes a elegir, no la frase de que no hay ninguna.
    pub numbered: bool,
    pub items: Vec<String>,
}

impl Explanation {
    fn row(&mut self, lang: Lang, label: Label, values: &[String]) {
        if !values.is_empty() {
            let values = values.iter().map(|v| display_text(v)).collect();
            self.rows.push((label.text(lang).to_owned(), values));
        }
    }
}

/// Lo que se explica de `diagnosis`, en el idioma `lang`.
pub fn explanation(diagnosis: &Diagnosis, lang: Lang, options: &TextOptions) -> Explanation {
    let mut explanation = Explanation::default();
    let program = program_name(lang, diagnosis);
    let notes = |explanation: &mut Explanation| {
        let own = diagnosis.notes.iter().map(|note| notes::note(lang, note));
        explanation.notes = own
            .chain(options.extra_notes.iter().cloned())
            .map(|note| display_text(&note))
            .collect();
    };

    if diagnosis.verdict == Verdict::Unknown {
        explanation.headline = summary::nothing_to_explain(lang).to_owned();
        notes(&mut explanation);
        return explanation;
    }

    let inbound = diagnosis
        .connection
        .as_ref()
        .and_then(|c| c.direction)
        .or_else(|| diagnosis.query.as_ref().and_then(|q| q.direction))
        == Some(Direction::Inbound);
    let who = headline_name(diagnosis, program);
    explanation.headline = display_text(&summary::headline(lang, diagnosis.verdict, inbound, &who));

    let mut row = |label: Label, values: &[String]| explanation.row(lang, label, values);
    row(Label::Program, &program_lines(lang, diagnosis, program));
    if let Some(connection) = &diagnosis.connection {
        row(Label::Connection, &[summary::connection(lang, connection)]);
    } else if let Some(query) = &diagnosis.query {
        row(Label::Connection, &[summary::query(lang, query)]);
    }
    if !diagnosis.simulation.is_empty() {
        let results = diagnosis
            .simulation
            .iter()
            .map(|s| (ip_label(s), summary::layer_result(lang, s)));
        row(Label::Result, &merge_by_layer(lang, results));
    }
    match diagnosis.verdict {
        Verdict::Permitted => {
            row(Label::AllowedBy, &[summary::allowed_by(lang, diagnosis)]);
            if let Some(text) = primary(diagnosis).and_then(|s| summary::why_it_passes(lang, s)) {
                row(Label::WhyItWins, &[text]);
            }
        }
        Verdict::Depends => row(
            Label::DecidedBy,
            &[summary::pending(lang, primary(diagnosis))],
        ),
        Verdict::Blocked | Verdict::Unknown => {
            row(Label::BlockedBy, &[summary::blocked_by(lang, diagnosis)]);
            if let (Some(strength), Some(sublayer)) = (diagnosis.strength, &diagnosis.sublayer)
                && let Some(text) =
                    summary::why_it_wins(lang, strength, sublayer, diagnosis.arbitration.as_ref())
            {
                row(Label::WhyItWins, &[text]);
            }
            if let Some(others) = &diagnosis.others {
                row(
                    Label::Others,
                    &[summary::others(lang, others, program, inbound)],
                );
            }
        }
    }
    let exceptions = diagnosis.simulation.iter().flat_map(|s| {
        s.exceptions
            .iter()
            .map(move |e| (ip_label(s), summary::exception(lang, e)))
    });
    let exceptions = merge_by_layer(lang, exceptions);
    if !exceptions.is_empty() {
        row(Label::Exceptions, &exceptions);
    }
    if let (Some(arbitration), Some(case)) = (&diagnosis.arbitration, diagnosis.case)
        && !matches!(
            case,
            Case::Rewall | Case::Callout | Case::Capability | Case::FilterGone
        )
    {
        row(Label::Rewall, &[summary::rewall(lang, arbitration)]);
    }

    let mut items: Vec<String> = diagnosis
        .actions
        .iter()
        .map(|action| summary::action(lang, action, program))
        .collect();
    let numbered = !items.is_empty();
    if items.is_empty() {
        items.push(summary::no_action(lang, diagnosis.verdict, diagnosis.case).to_owned());
    }
    if let Some(command) = options
        .details_command
        .as_deref()
        .filter(|_| !options.details)
    {
        items.push(summary::see_details(lang, command));
    }
    explanation.actions = Some(Actions {
        numbered,
        items: items.iter().map(|item| display_text(item)).collect(),
    });
    notes(&mut explanation);
    if options.details {
        let mut text = String::new();
        details(&mut text, lang, diagnosis);
        explanation.details = Some(text);
    }
    explanation
}

/// Quién, en el titular: el nombre legible y, si es otro, el ejecutable entre paréntesis
/// (`Java(TM) Platform SE binary (java.exe)`).
fn headline_name(diagnosis: &Diagnosis, program: &str) -> String {
    match (&diagnosis.program.name, &diagnosis.program.exe_name) {
        (Some(name), Some(exe)) if !name.eq_ignore_ascii_case(exe) => format!("{name} ({exe})"),
        _ => program.to_owned(),
    }
}

/// La fila "Programa": nombre legible, editor y firma, como en el ejemplo de `PLANS.md`
/// (`Java(TM) Platform SE binary · Oracle America, Inc. (firmado)`), la ruta y lo que no se
/// sabe.
fn program_lines(lang: Lang, diagnosis: &Diagnosis, program: &str) -> Vec<String> {
    let p = &diagnosis.program;
    let mut first = p.name.clone().unwrap_or_else(|| program.to_owned());
    if let Some(IdentityStatus::Known(identity)) = &p.identity {
        let company = identity
            .version
            .as_ref()
            .and_then(|v| v.company.as_deref())
            .map(str::trim)
            .filter(|c| !c.is_empty());
        if let Some(company) = company {
            first.push_str(" · ");
            first.push_str(company);
        }
        let signature = summary::signature(lang, &identity.signature, company);
        let _ = write!(first, " ({signature})");
    }
    let mut lines = vec![first];
    if let Some(path) = p.path.as_ref().or(p.nt_path.as_ref()) {
        lines.push(path.clone());
    }
    lines.extend(
        p.identity
            .as_ref()
            .and_then(|identity| summary::unknown_identity(lang, identity)),
    );
    if let Some(sid) = &p.package_sid {
        lines.push(summary::store_app(lang, sid));
    }
    lines
}

fn program_name(lang: Lang, diagnosis: &Diagnosis) -> &str {
    match &diagnosis.program.exe_name {
        Some(exe) => exe,
        None => summary::unnamed_program(lang, diagnosis.program.package_sid.is_some()),
    }
}

/// `IPv4` o `IPv6`, según la capa.
fn ip_label(simulation: &LayerSimulation) -> &'static str {
    if simulation.layer_name.contains("_V6") {
        "IPv6"
    } else {
        "IPv4"
    }
}

/// Junta líneas iguales de varias capas: `IPv4 e IPv6: …`.
fn merge_by_layer(lang: Lang, items: impl Iterator<Item = (&'static str, String)>) -> Vec<String> {
    // El índice por texto evita comparar cada línea con todas las anteriores (auditoría de la
    // fase 2, F-9c4ae94c37).
    let mut merged: Vec<(Vec<&'static str>, String)> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for (label, text) in items {
        rewall_model::work::charge(1);
        match positions.get(&text).and_then(|&i| merged.get_mut(i)) {
            Some((labels, _)) => {
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
            None => {
                positions.insert(text.clone(), merged.len());
                merged.push((vec![label], text));
            }
        }
    }
    merged
        .into_iter()
        .map(|(labels, text)| format!("{}{text}", summary::ip_versions(lang, &labels)))
        .collect()
}

/// La capa que se explica: la primera con el veredicto del diagnóstico.
fn primary(diagnosis: &Diagnosis) -> Option<&LayerSimulation> {
    diagnosis
        .simulation
        .iter()
        .find(|s| s.verdict == diagnosis.verdict)
}

/// Una fila con etiqueta: cada elemento de `values` empieza en una línea nueva y se parte al
/// ancho del texto.
fn row(out: &mut String, lang: Lang, label: Label, values: &[String]) {
    put_row(out, label.text(lang), values);
}

fn put_row(out: &mut String, label: &str, values: &[String]) {
    let pad = INDENT.len() + LABEL_WIDTH + GAP.len();
    let width = TEXT_WIDTH.saturating_sub(pad);
    let mut first = true;
    for value in values {
        for line in wrap(value, width) {
            if first {
                let _ = writeln!(out, "{INDENT}{label:<LABEL_WIDTH$}{GAP}{line}");
                first = false;
            } else {
                let _ = writeln!(out, "{:pad$}{line}", "");
            }
        }
    }
}

/// El título de una sección, con una línea en blanco delante.
fn heading(out: &mut String, text: &str) {
    out.push('\n');
    out.push_str(INDENT);
    out.push_str(text);
    out.push('\n');
}

/// Un elemento de lista con sangría francesa.
fn list_item(out: &mut String, marker: &str, text: &str) {
    let lead = format!("{INDENT}{INDENT}{marker} ");
    let pad = lead.chars().count();
    for (i, line) in wrap(text, TEXT_WIDTH.saturating_sub(pad))
        .into_iter()
        .enumerate()
    {
        if i == 0 {
            let _ = writeln!(out, "{lead}{line}");
        } else {
            let _ = writeln!(out, "{:pad$}{line}", "");
        }
    }
}

/// Parte un texto en líneas de como mucho `width` caracteres, por los espacios. Una palabra
/// más larga se corta, para que la consola no la parta por su cuenta y la siga en la primera
/// columna; una ruta (lleva `\`) va entera y sola en su línea, para poder copiarla. Antes lo limpia ([`display_text`]): todo lo que
/// se escribe en filas y listas pasa por aquí.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let text = display_text(text);
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut len = 0;
    for word in text.split_whitespace() {
        let word_len = word.chars().count();
        if len > 0 && len + 1 + word_len > width {
            lines.push(std::mem::take(&mut line));
            len = 0;
        }
        if len > 0 {
            line.push(' ');
            len += 1;
        }
        if word_len > width && width > 0 && !word.contains('\\') {
            let chars: Vec<char> = word.chars().collect();
            let mut chunks = chars.chunks(width).peekable();
            while let Some(chunk) = chunks.next() {
                line.extend(chunk);
                len += chunk.len();
                if chunks.peek().is_some() {
                    lines.push(std::mem::take(&mut line));
                    len = 0;
                }
            }
            continue;
        }
        line.push_str(word);
        len += word_len;
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Auditoría de la fase 2, `F-9c4ae94c37`: con muchas excepciones distintas, juntarlas
    /// comparaba cada una con todas las anteriores.
    #[test]
    fn juntar_excepciones_distintas_no_es_cuadratico() {
        let items = (0..5_000).map(|i| ("IPv4", format!("excepción {i}")));
        let (merged, _) =
            rewall_model::work::with_budget(20_000, || merge_by_layer(Lang::Es, items));
        assert_eq!(merged.len(), 5_000);
        // Las iguales de las dos capas se siguen juntando.
        let both = [("IPv4", "x".to_owned()), ("IPv6", "x".to_owned())];
        assert_eq!(merge_by_layer(Lang::Es, both.into_iter()).len(), 1);
    }
}
