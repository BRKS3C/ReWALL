//! Un [`Diagnosis`] como texto para el usuario (como el ejemplo de `PLANS.md`, "Salida"), en el
//! idioma que pida quien lo enseña.
//!
//! El texto tiene que poder leerlo alguien que no sabe qué es WFP: dice qué programa es, qué
//! lo bloquea y por qué gana, con los nombres exactos entre comillas, y qué se puede hacer.
//!
//! Aquí se decide qué filas salen y cómo se colocan; las frases están en `texts.rs`.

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
    let mut out = String::new();
    let program = program_name(lang, diagnosis);

    if diagnosis.verdict == Verdict::Unknown {
        out.push_str(summary::nothing_to_explain(lang));
        out.push('\n');
        write_notes(&mut out, lang, diagnosis, options);
        return out;
    }

    let inbound = diagnosis
        .connection
        .as_ref()
        .and_then(|c| c.direction)
        .or_else(|| diagnosis.query.as_ref().and_then(|q| q.direction))
        == Some(Direction::Inbound);
    let who = headline_name(diagnosis, program);
    out.push_str(&display_text(&summary::headline(
        lang,
        diagnosis.verdict,
        inbound,
        &who,
    )));
    out.push_str("\n\n");

    let mut row = |label: Label, values: &[String]| row(&mut out, lang, label, values);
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

    heading(&mut out, summary::what_to_do_heading(lang));
    if diagnosis.actions.is_empty() {
        let text = summary::no_action(lang, diagnosis.verdict, diagnosis.case);
        list_item(&mut out, "-", text);
    }
    for (i, action) in diagnosis.actions.iter().enumerate() {
        list_item(
            &mut out,
            &format!("{}.", i + 1),
            &summary::action(lang, action, program),
        );
    }
    if let Some(command) = options
        .details_command
        .as_deref()
        .filter(|_| !options.details)
    {
        let marker = if diagnosis.actions.is_empty() {
            "-".to_owned()
        } else {
            format!("{}.", diagnosis.actions.len() + 1)
        };
        list_item(&mut out, &marker, &summary::see_details(lang, command));
    }
    write_notes(&mut out, lang, diagnosis, options);
    if options.details {
        details(&mut out, lang, diagnosis);
    }
    out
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
    let mut merged: Vec<(Vec<&'static str>, String)> = Vec::new();
    for (label, text) in items {
        match merged.iter_mut().find(|(_, t)| *t == text) {
            Some((labels, _)) => {
                if !labels.contains(&label) {
                    labels.push(label);
                }
            }
            None => merged.push((vec![label], text)),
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
    let label = label.text(lang);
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

fn write_notes(out: &mut String, lang: Lang, diagnosis: &Diagnosis, options: &TextOptions) {
    if diagnosis.notes.is_empty() && options.extra_notes.is_empty() {
        return;
    }
    heading(out, summary::notes_heading(lang));
    for note in &diagnosis.notes {
        list_item(out, "-", &notes::note(lang, note));
    }
    for note in &options.extra_notes {
        list_item(out, "-", note);
    }
}

/// Parte un texto en líneas de como mucho `width` caracteres, por los espacios. Una palabra
/// más larga (una ruta) va sola en su línea. Antes lo limpia ([`display_text`]): todo lo que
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
        line.push_str(word);
        len += word_len;
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}
