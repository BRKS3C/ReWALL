//! Topes que se comprueban sobre el texto antes de dárselo a `roxmltree`.
//!
//! `roxmltree` construye el árbol entero antes de que el lector mire nada, y lo que cuesta no
//! lo acota el tope en bytes ([`crate::MAX_STATE_BYTES`]): una copia hecha a propósito, que
//! cabe en ese tope, puede crear muchos más nodos que una real del mismo tamaño. Por eso el
//! texto se recorre antes una vez, sin construir nada, y se rechaza lo que pasa de los topes
//! (W5 en `THREAT-MODEL.md`), y también lo que netsh no escribe nunca y a roxmltree le cuesta
//! un tiempo cuadrático: espacios de nombres (`xmlns`) y etiquetas con muchos atributos. Por
//! último, roxmltree reserva memoria según los `=` del texto, y también tienen tope. Los topes se midieron con dos copias reales (2026-12-22): el
//! fixture del caso amwall (2,9 MB) y un `show state` de Windows 11 26300 (2,3 MB, 622
//! filtros).

use crate::NetshError;

/// Tope de nodos de `roxmltree` (el documento, elementos, textos, comentarios e
/// instrucciones). Una copia real tiene un nodo cada 16,3 bytes (fixture de amwall: 177 736
/// nodos) o cada 16,5 (Windows 11: 139 216). Con un nodo cada 16 bytes cabe la copia real más
/// grande que se acepta ([`crate::MAX_STATE_BYTES`] / 16 = 2²⁴), 94 veces los nodos del
/// fixture, y una copia hecha de elementos mínimos (`<a/>x`, un nodo cada 2,5 bytes) no ocupa
/// más memoria que una real de ese tamaño.
pub(crate) const MAX_NODES: u32 = 1 << 24;

/// Tope de atributos de una etiqueta (se cuentan sus `=` fuera de las comillas). netsh escribe
/// como mucho uno (`numItems`) en las dos copias medidas. roxmltree compara cada atributo con
/// los anteriores de la misma etiqueta, hasta 65 535 por etiqueta (un coste cuadrático que
/// puede colgar la lectura); con 16 son como mucho 120 comparaciones.
pub(crate) const MAX_ATTRIBUTES: usize = 16;

/// Tope de signos `=` en todo el documento, también en los textos: antes de analizar,
/// roxmltree reserva sitio para un atributo por cada uno (hasta uno cada 5 bytes; con 256 MiB
/// de `=`, unos 3 GB de memoria comprometida). Hay 2348 en el fixture de amwall y 1452 en la
/// copia de Windows 11, unos 210 000 en una copia real de [`crate::MAX_STATE_BYTES`]. Con 2²⁰
/// cabe cinco veces esa, son 446 veces los del fixture y la reserva no pasa de unos 64 MB.
pub(crate) const MAX_EQUALS_SIGNS: usize = 1 << 20;

/// Tope de niveles de elementos anidados, contando la raíz. netsh anida como mucho una docena;
/// `roxmltree` recorre los hijos por recursión y sin tope propio, así que un anidamiento hondo
/// podría desbordar la pila (auditoría de la fase 2, F-42800e870d).
pub(crate) const MAX_DEPTH: usize = 64;

/// Tope de tramos CDATA. netsh no escribe ninguno; `roxmltree` junta los contiguos en un solo
/// texto copiando cada vez lo acumulado, así que miles seguidos costarían un tiempo cuadrático
/// (auditoría de la fase 2, F-8325c7f489).
pub(crate) const MAX_CDATA_SECTIONS: usize = 16;

/// Comprueba los topes sobre el texto del documento, ya recortado.
pub(crate) fn check(xml: &str) -> Result<(), NetshError> {
    let bytes = xml.as_bytes();
    if bytes.iter().filter(|&&b| b == b'=').count() > MAX_EQUALS_SIGNS {
        return Err(NetshError::TooManyEqualsSigns {
            max: MAX_EQUALS_SIGNS,
        });
    }
    scan(bytes, u64::from(MAX_NODES)).map(|_| ())
}

/// Recorre el documento y devuelve una cota superior de los nodos que crearía `roxmltree`:
/// el documento, uno por cada elemento, comentario, instrucción o tramo CDATA, y uno por cada
/// tramo de texto entre dos marcas (también si solo son espacios: roxmltree los guarda). Se
/// para en cuanto pasa de `max_nodes` o encuentra una etiqueta con una declaración `xmlns` o
/// con más de [`MAX_ATTRIBUTES`] atributos.
///
/// Tiene que cortar las marcas donde las corta roxmltree: si diera una por cerrada antes de
/// tiempo, unas comillas sueltas en lo que sigue esconderían las etiquetas de verdad (revisión
/// de la rama, prompt 14d).
fn scan(bytes: &[u8], max_nodes: u64) -> Result<u64, NetshError> {
    let too_many = || NetshError::TooManyNodes { max: MAX_NODES };
    let mut nodes: u64 = 1;
    let mut pos = 0;
    let mut depth: usize = 0;
    let mut cdata_sections: usize = 0;
    while let Some(offset) = bytes[pos..].iter().position(|&b| b == b'<') {
        let start = pos + offset;
        // Texto desde la marca anterior.
        if start > pos {
            nodes += 1;
        }
        let rest = &bytes[start..];
        let (len, node) = if rest.starts_with(b"<!--") {
            // El cierre se busca tras el `<!--`, como roxmltree: `<!-->` no es un comentario
            // cerrado.
            (find(&rest[4..], b"-->").map(|i| i + 7), true)
        } else if rest.starts_with(b"<![CDATA[") {
            // roxmltree lo junta con el texto de al lado: contarlo aparte solo cuenta de más.
            cdata_sections += 1;
            if cdata_sections > MAX_CDATA_SECTIONS {
                return Err(NetshError::TooManyCdataSections {
                    max: MAX_CDATA_SECTIONS,
                });
            }
            (find(rest, b"]]>").map(|i| i + 3), true)
        } else if rest.starts_with(b"<?") {
            (find(rest, b"?>").map(|i| i + 2), true)
        } else {
            let tag = read_tag(rest);
            let line = || line_at(bytes, start);
            if tag.xmlns {
                return Err(NetshError::Namespace { line: line() });
            }
            if tag.attributes > MAX_ATTRIBUTES {
                return Err(NetshError::TooManyAttributes {
                    line: line(),
                    max: MAX_ATTRIBUTES,
                });
            }
            let closing = rest.starts_with(b"</");
            if closing {
                depth = depth.saturating_sub(1);
            } else if let Some(len) = tag.len
                && !rest[..len].ends_with(b"/>")
            {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err(NetshError::TooDeep {
                        line: line(),
                        max: MAX_DEPTH,
                    });
                }
            }
            // Un cierre (`</a>`) no crea ningún nodo.
            (tag.len, !closing)
        };
        if node {
            nodes += 1;
        }
        if nodes > max_nodes {
            return Err(too_many());
        }
        // Una marca sin cerrar: roxmltree fallará ahí, sin crear más nodos.
        let Some(len) = len else {
            return Ok(nodes);
        };
        pos = start + len;
    }
    if pos < bytes.len() {
        nodes += 1;
    }
    if nodes > max_nodes {
        return Err(too_many());
    }
    Ok(nodes)
}

/// Lo que el recorrido mira de una etiqueta.
struct Tag {
    /// Hasta su `>` incluido; `None` si no se cierra.
    len: Option<usize>,
    /// Sus `=` fuera de las comillas: una cota de sus atributos.
    attributes: usize,
    /// Lleva `xmlns` fuera de las comillas: declara un espacio de nombres.
    xmlns: bool,
}

/// La etiqueta que empieza en `tag[0]` (`<`), hasta su `>`, saltando lo que haya entre
/// comillas (los valores de los atributos pueden llevar `>`, `=` o `xmlns`). Se para en
/// cuanto pasa de los topes, para no recorrer entera una etiqueta enorme.
fn read_tag(tag: &[u8]) -> Tag {
    let mut quote = None;
    let mut attributes = 0;
    let mut xmlns = false;
    for (i, &b) in tag.iter().enumerate().skip(1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => {
                return Tag {
                    len: Some(i + 1),
                    attributes,
                    xmlns,
                };
            }
            None if b == b'=' => attributes += 1,
            None if b == b'x' && tag[i..].starts_with(b"xmlns") => xmlns = true,
            None => {}
        }
        if xmlns || attributes > MAX_ATTRIBUTES {
            break;
        }
    }
    Tag {
        len: None,
        attributes,
        xmlns,
    }
}

/// Línea (desde 1) en la que está el byte `pos`. Solo se calcula para un error.
fn line_at(bytes: &[u8], pos: usize) -> usize {
    bytes[..pos].iter().filter(|&&b| b == b'\n').count() + 1
}

/// Posición de `needle` en `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn real_nodes(xml: &str) -> u64 {
        let doc = roxmltree::Document::parse(xml).expect("XML válido");
        u64::try_from(doc.descendants().count()).unwrap()
    }

    #[test]
    fn cuenta_al_menos_los_nodos_de_roxmltree() {
        let cases = [
            ("<wfpstate/>", true),
            (
                "<wfpstate>\n\t<a numItems=\"1\">\n\t\t<item>x</item>\n\t</a>\n\t<b/>\n</wfpstate>",
                true,
            ),
            // El `>` de un atributo no cierra la etiqueta; lo de dentro de un comentario no
            // son nodos.
            (
                "<?xml version=\"1.0\"?>\n<wfpstate><a b='>'/>t<!-- <c/> -->u</wfpstate>",
                false,
            ),
            ("<wfpstate>a<![CDATA[<b/>]]>c<?pi x?></wfpstate>", false),
        ];
        for (xml, exact) in cases {
            let real = real_nodes(xml);
            let counted = scan(xml.as_bytes(), u64::MAX).unwrap();
            assert!(counted >= real, "{xml}: {counted} < {real}");
            if exact {
                assert_eq!(counted, real, "{xml}");
            }
        }
    }

    /// Revisión de la rama (prompt 14d): para roxmltree, el comentario `<!-->…-->` acaba en el
    /// segundo `-->`. Si el recorrido lo da por cerrado en el primero, el `<x "` de dentro abre
    /// unas comillas falsas que esconden las etiquetas de verdad, y los topes no se comprueban.
    #[test]
    fn regresion_las_comillas_de_un_comentario_no_esconden_etiquetas() {
        let document = |tag: &str| format!("<wfpstate><!--><x \" -->{tag}<!--\" >--></wfpstate>");
        // El documento, la raíz, dos comentarios y la etiqueta.
        assert_eq!(real_nodes(&document("<a/>")), 5);
        let xmlns = document("<a xmlns:b='u'/>");
        assert!(matches!(check(&xmlns), Err(NetshError::Namespace { .. })));
        let attributes: String = (0..=MAX_ATTRIBUTES).map(|i| format!(" a{i}='1'")).collect();
        let many = document(&format!("<a{attributes}/>"));
        assert!(matches!(
            check(&many),
            Err(NetshError::TooManyAttributes { .. })
        ));
    }

    #[test]
    fn se_para_al_pasar_del_tope() {
        let xml = "<wfpstate><a/><a/><a/></wfpstate>";
        assert_eq!(real_nodes(xml), 5);
        assert!(scan(xml.as_bytes(), 5).is_ok());
        assert!(matches!(
            scan(xml.as_bytes(), 4),
            Err(NetshError::TooManyNodes { .. })
        ));
    }
}
