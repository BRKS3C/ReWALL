//! Recorte del XML de `netsh wfp`: quita la BOM y la basura que hay tras el cierre de la raíz.
//!
//! `netsh wfp show state` escribe, después de `</wfpstate>`, un segundo elemento
//! (`<firewallState>…</firewallState>`), y eso no es XML válido. Se trabaja sobre los bytes,
//! antes de comprobar que es UTF-8, para que la basura no estorbe aunque no lo sea.

use std::ops::Range;

use crate::NetshError;
use crate::error::shorten;

const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";

/// El XML sin la BOM y sin lo que haya tras el cierre de la raíz. Sirve para cualquier XML de
/// `netsh wfp` (`show state`, `show filters`, `show netevents`).
///
/// Busca el nombre de la raíz (saltando la declaración, las instrucciones y los comentarios
/// del principio) y corta tras su **último** cierre, `</raíz>`. Una DTD se rechaza.
pub fn trim_document(bytes: &[u8]) -> Result<&[u8], NetshError> {
    document_range(bytes).map(|range| &bytes[range])
}

/// Rango de bytes de [`trim_document`].
pub(crate) fn document_range(bytes: &[u8]) -> Result<Range<usize>, NetshError> {
    // UTF-16 con BOM: netsh no lo escribe y el resto del lector solo entiende UTF-8.
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(NetshError::NotUtf8 { offset: 0 });
    }
    let start = if bytes.starts_with(UTF8_BOM) {
        UTF8_BOM.len()
    } else {
        0
    };
    let name = root_name(bytes, start)?;
    let name_bytes = &bytes[name.clone()];
    let unclosed = || NetshError::UnclosedRoot {
        root: shorten(&String::from_utf8_lossy(name_bytes)),
    };
    let tag_end = tag_end(bytes, name.end).ok_or_else(unclosed)?;
    // Raíz vacía: `<wfpstate/>`.
    if bytes[tag_end - 1] == b'/' {
        return Ok(start..tag_end + 1);
    }
    let end = closing_tag_end(bytes, tag_end + 1, name_bytes).ok_or_else(unclosed)?;
    Ok(start..end)
}

/// Posición del nombre del elemento raíz.
fn root_name(bytes: &[u8], mut pos: usize) -> Result<Range<usize>, NetshError> {
    loop {
        while bytes.get(pos).is_some_and(u8::is_ascii_whitespace) {
            pos += 1;
        }
        let rest = &bytes[pos..];
        if rest.starts_with(b"<?") {
            pos += find(rest, b"?>").ok_or(NetshError::NoRoot)? + 2;
        } else if rest.starts_with(b"<!--") {
            pos += find(rest, b"-->").ok_or(NetshError::NoRoot)? + 3;
        } else if rest.starts_with(b"<!DOCTYPE") {
            return Err(NetshError::Dtd);
        } else if rest.starts_with(b"<") && !rest.starts_with(b"<!") {
            let name_start = pos + 1;
            let len = bytes[name_start..]
                .iter()
                .position(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/')
                .unwrap_or(bytes.len() - name_start);
            if len == 0 {
                return Err(NetshError::NoRoot);
            }
            return Ok(name_start..name_start + len);
        } else {
            return Err(NetshError::NoRoot);
        }
    }
}

/// Posición del `>` que cierra la etiqueta que empieza antes de `from`, saltando lo que haya
/// entre comillas (los valores de los atributos).
fn tag_end(bytes: &[u8], from: usize) -> Option<usize> {
    let mut quote = None;
    for (i, &b) in bytes.iter().enumerate().skip(from) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

/// Posición justo tras el último `</nombre>` (o `</nombre >`) que empieza en `from` o
/// después. No confunde `</wfpstate>` con `</wfpstateOtro>`.
fn closing_tag_end(bytes: &[u8], from: usize, name: &[u8]) -> Option<usize> {
    let mut needle = Vec::with_capacity(name.len() + 2);
    needle.extend_from_slice(b"</");
    needle.extend_from_slice(name);
    let mut end = bytes.len();
    while end >= from + needle.len() {
        let rel = bytes[from..end]
            .windows(needle.len())
            .rposition(|w| w == needle.as_slice())?;
        let pos = from + rel;
        let mut i = pos + needle.len();
        while bytes.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        if bytes.get(i) == Some(&b'>') {
            return Some(i + 1);
        }
        end = pos + needle.len() - 1;
    }
    None
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// El final real de un `netsh wfp show state` (copia del 2026-12-18), con CRLF.
    const REAL_TAIL: &str = "\t<ikeextSas/>\r\n</wfpstate>\r\n<firewallState>\r\n\t\
        <dynamicKeywordAddresses/>\r\n</firewallState>\r\n";

    fn trimmed(input: &[u8]) -> &str {
        std::str::from_utf8(trim_document(input).unwrap()).unwrap()
    }

    #[test]
    fn cuts_real_garbage() {
        let input = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<wfpstate>\r\n{REAL_TAIL}"
        );
        let out = trimmed(input.as_bytes());
        assert!(out.ends_with("</wfpstate>"));
        assert!(!out.contains("firewallState"));
        assert!(out.starts_with("<?xml"));
    }

    #[test]
    fn strips_bom() {
        let mut input = UTF8_BOM.to_vec();
        input.extend_from_slice(b"<wfpstate><a/></wfpstate>");
        assert_eq!(trimmed(&input), "<wfpstate><a/></wfpstate>");
        // Sin BOM, igual.
        assert_eq!(
            trimmed(b"<wfpstate><a/></wfpstate>"),
            "<wfpstate><a/></wfpstate>"
        );
    }

    #[test]
    fn garbage_that_is_not_utf8_is_cut_before_checking() {
        let mut input = b"<wfpstate/>".to_vec();
        input.extend_from_slice(&[0xFF, 0xFE, 0x00, b'<', b'x']);
        assert_eq!(trimmed(&input), "<wfpstate/>");
    }

    #[test]
    fn empty_root_and_attributes() {
        assert_eq!(trimmed(b"<wfpstate />basura"), "<wfpstate />");
        assert_eq!(
            trimmed(b"<wfpstate a=\"x/>\">t</wfpstate >\n<otro/>"),
            "<wfpstate a=\"x/>\">t</wfpstate >"
        );
    }

    #[test]
    fn skips_declaration_and_comments() {
        let input = b"\n<?xml version=\"1.0\"?>\n<!-- c --><wfpstate></wfpstate><!-- f -->";
        assert_eq!(
            trimmed(input),
            "\n<?xml version=\"1.0\"?>\n<!-- c --><wfpstate></wfpstate>"
        );
    }

    #[test]
    fn last_closing_tag_wins_and_similar_names_do_not_count() {
        assert_eq!(
            trimmed(b"<w><x>a</x></w><w2></w2></wOtro>"),
            "<w><x>a</x></w>"
        );
        // El último cierre: lo que quede entre los dos lo rechazará después el XML.
        assert_eq!(trimmed(b"<w></w>x</w>y"), "<w></w>x</w>");
    }

    #[test]
    fn errors() {
        assert!(matches!(trim_document(b""), Err(NetshError::NoRoot)));
        assert!(matches!(trim_document(b"  \r\n"), Err(NetshError::NoRoot)));
        assert!(matches!(trim_document(b"texto"), Err(NetshError::NoRoot)));
        assert!(matches!(trim_document(b"<?xml"), Err(NetshError::NoRoot)));
        assert!(matches!(
            trim_document(b"<!DOCTYPE w [<!ENTITY a \"b\">]><w>&a;</w>"),
            Err(NetshError::Dtd)
        ));
        assert!(matches!(
            trim_document(b"<wfpstate><layers>"),
            Err(NetshError::UnclosedRoot { root }) if root == "wfpstate"
        ));
        assert!(matches!(
            trim_document(b"<wfpstate"),
            Err(NetshError::UnclosedRoot { .. })
        ));
        assert!(matches!(
            trim_document(b"\xFF\xFE<\x00w\x00/\x00>\x00"),
            Err(NetshError::NotUtf8 { offset: 0 })
        ));
    }
}
