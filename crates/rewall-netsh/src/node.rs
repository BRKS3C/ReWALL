//! Ayudas para recorrer el árbol de `roxmltree` y construir los errores con su contexto.

use roxmltree::Node;

use crate::error::shorten;
use crate::{NetshError, Place};

/// Dice dónde se está leyendo (`filtro 90255 (línea 54117)`). Se llama solo si hay un error:
/// calcular la línea recorre el texto desde el principio.
pub(crate) type Ctx<'c> = &'c dyn Fn() -> Place;

/// Línea (desde 1) en la que empieza un nodo.
pub(crate) fn line(node: Node<'_, '_>) -> u32 {
    node.document().text_pos_at(node.range().start).row
}

pub(crate) fn elements<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    node.children().filter(Node::is_element)
}

/// Los `<item>` de una lista de netsh (`<filters numItems="3"><item>…`).
pub(crate) fn items<'a, 'i>(node: Node<'a, 'i>) -> impl Iterator<Item = Node<'a, 'i>> {
    elements(node).filter(|n| n.has_tag_name("item"))
}

pub(crate) fn child<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    elements(node).find(|n| n.has_tag_name(name))
}

/// Texto de un elemento, sin espacios a los lados; vacío si no tiene.
pub(crate) fn text<'a>(node: Node<'a, '_>) -> &'a str {
    node.text().unwrap_or("").trim()
}

/// Texto de un hijo, si existe y no está vacío (`<serviceName/>` cuenta como ausente).
pub(crate) fn optional_text<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    child(node, name).map(text).filter(|t| !t.is_empty())
}

pub(crate) fn required<'a, 'i>(
    node: Node<'a, 'i>,
    name: &'static str,
    ctx: Ctx<'_>,
) -> Result<Node<'a, 'i>, NetshError> {
    child(node, name).ok_or_else(|| NetshError::Missing {
        context: ctx(),
        element: name,
    })
}

/// Texto de un hijo obligatorio: falta si no está o está vacío.
pub(crate) fn required_text<'a>(
    node: Node<'a, '_>,
    name: &'static str,
    ctx: Ctx<'_>,
) -> Result<&'a str, NetshError> {
    optional_text(node, name).ok_or_else(|| NetshError::Missing {
        context: ctx(),
        element: name,
    })
}

/// El elemento con el dato de un valor de netsh: el primer hijo que no es `<type>`
/// (`<weight><type>FWP_UINT8</type><uint8>8</uint8></weight>`).
pub(crate) fn data_node<'a, 'i>(node: Node<'a, 'i>) -> Option<Node<'a, 'i>> {
    elements(node).find(|n| !n.has_tag_name("type"))
}

pub(crate) fn data_text<'a>(node: Node<'a, '_>) -> &'a str {
    data_node(node).map_or("", text)
}

/// El valor de `element` no es un número de `bits` bits.
pub(crate) fn invalid(ctx: Ctx<'_>, element: &'static str, value: &str, bits: u32) -> NetshError {
    NetshError::Invalid {
        context: ctx(),
        element,
        value: shorten(value),
        bits,
    }
}

/// Un entero sin signo en decimal o, con `0x`, en hexadecimal.
pub(crate) fn parse_uint(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    }
}

/// Un entero sin signo que debe caber en `T`.
pub(crate) fn parse_uint_as<T: TryFrom<u64>>(text: &str) -> Option<T> {
    parse_uint(text).and_then(|v| T::try_from(v).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        assert_eq!(parse_uint("9223372036854775808"), Some(1 << 63));
        assert_eq!(parse_uint("0x8000000000000000"), Some(1 << 63));
        assert_eq!(parse_uint("0XfFfE"), Some(0xfffe));
        assert_eq!(parse_uint("18446744073709551616"), None);
        assert_eq!(parse_uint("-1"), None);
        assert_eq!(parse_uint(""), None);
        assert_eq!(parse_uint("0x"), None);
        assert_eq!(parse_uint_as::<u16>("65534"), Some(0xfffe));
        assert_eq!(parse_uint_as::<u16>("65536"), None);
        assert_eq!(parse_uint_as::<u8>("300"), None);
    }

    #[test]
    fn line_numbers() {
        let doc = roxmltree::Document::parse("<a>\n<b/>\r\n<c>x</c></a>").unwrap();
        let root = doc.root_element();
        assert_eq!(line(root), 1);
        assert_eq!(line(child(root, "c").unwrap()), 3);
        assert_eq!(optional_text(root, "b"), None);
        assert_eq!(optional_text(root, "c"), Some("x"));
    }
}
