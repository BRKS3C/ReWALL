//! El idioma de los textos que ve el usuario (R42, D9): español o inglés.
//!
//! El idioma **se pasa siempre como parámetro**, nunca es global: el servicio es LocalSystem y no
//! sabe el del usuario, así que lo elige quien enseña el texto (la bandeja, la ventana o la CLI).
//! Lo que viaja entre ellos son datos ([`crate::ProbeError`], `rewall_diag::Diagnosis`…) y se
//! redactan al pintarlos.
//!
//! Un texto se escribe con sus dos idiomas juntos, con [`Lang::pick`] si es fijo o con
//! [`tr!`](crate::tr) si lleva valores: si falta una traducción, no compila.

/// El idioma en el que se redacta un texto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    Es,
    En,
}

impl Lang {
    /// Los dos, para recorrerlos en los tests.
    pub const ALL: [Self; 2] = [Self::Es, Self::En];

    /// El de una lista de idiomas preferidos (`es-MX`, `en-US`…), el primero delante: español si
    /// el primero es español, de cualquier región; si no, o si no hay ninguno, inglés.
    pub fn from_preferred<T: AsRef<str>>(tags: impl IntoIterator<Item = T>) -> Self {
        match tags.into_iter().next() {
            Some(tag) if is_spanish(tag.as_ref()) => Self::Es,
            _ => Self::En,
        }
    }

    /// Un texto fijo, en este idioma.
    pub fn pick<T>(self, es: T, en: T) -> T {
        match self {
            Self::Es => es,
            Self::En => en,
        }
    }

    /// Una lista: "a", "a y b", "a, b y c". No sirve si lo último puede empezar por «i» (en español
    /// sería "e").
    pub fn join(self, items: &[String]) -> String {
        match items {
            [] => String::new(),
            [one] => one.clone(),
            [rest @ .., last] => {
                let and = self.pick("y", "and");
                format!("{} {and} {last}", rest.join(", "))
            }
        }
    }
}

/// `true` si el idioma principal de una etiqueta BCP 47 es `es` (`es`, `es-ES`, `es-419`).
fn is_spanish(tag: &str) -> bool {
    tag.split(['-', '_'])
        .next()
        .is_some_and(|language| language.eq_ignore_ascii_case("es"))
}

/// Un texto con valores, en el idioma `$lang`: primero en español y después en inglés. Los valores
/// van dentro del texto (`{name}`) y son variables de quien llama.
///
/// ```
/// use rewall_model::{Lang, tr};
/// let name = "java.exe";
/// assert_eq!(tr!(Lang::En, "falta {name}", "{name} is missing"), "java.exe is missing");
/// ```
///
/// Sin la traducción, no compila:
///
/// ```compile_fail
/// use rewall_model::{Lang, tr};
/// let name = "java.exe";
/// let _ = tr!(Lang::Es, "falta {name}");
/// ```
#[macro_export]
macro_rules! tr {
    ($lang:expr, $es:literal, $en:literal $(,)?) => {
        match $lang {
            $crate::Lang::Es => ::std::format!($es),
            $crate::Lang::En => ::std::format!($en),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn espanol_de_cualquier_region_si_es_el_primero() {
        for tag in ["es-ES", "es-MX", "es-419", "es", "ES-ar", "es_ES"] {
            assert_eq!(Lang::from_preferred([tag, "en-US"]), Lang::Es, "{tag}");
        }
    }

    #[test]
    fn cualquier_otro_idioma_es_ingles() {
        // `est` es estonio y `esu`, yupik: solo cuentan como español si la etiqueta es `es`.
        for tag in [
            "en-US", "fr-FR", "ca-ES", "eu-ES", "est", "esu-US", "pt-BR", "",
        ] {
            assert_eq!(Lang::from_preferred([tag]), Lang::En, "{tag}");
        }
    }

    #[test]
    fn el_espanol_detras_de_otro_idioma_no_cuenta() {
        assert_eq!(Lang::from_preferred(["en-GB", "es-ES"]), Lang::En);
        assert_eq!(Lang::from_preferred(Vec::<String>::new()), Lang::En);
    }

    #[test]
    fn una_lista_acaba_en_y_o_en_and() {
        let items = ["a", "b", "c"].map(str::to_owned);
        for (n, es, en) in [
            (0, "", ""),
            (1, "a", "a"),
            (2, "a y b", "a and b"),
            (3, "a, b y c", "a, b and c"),
        ] {
            assert_eq!(Lang::Es.join(&items[..n]), es);
            assert_eq!(Lang::En.join(&items[..n]), en);
        }
    }

    #[test]
    fn un_texto_sale_en_el_idioma_que_se_pide() {
        assert_eq!(Lang::Es.pick("Notas", "Notes"), "Notas");
        assert_eq!(Lang::En.pick("Notas", "Notes"), "Notes");
        let n = 3;
        assert_eq!(tr!(Lang::Es, "{n} filtros", "{n} filters"), "3 filtros");
        assert_eq!(tr!(Lang::En, "{n} filtros", "{n} filters"), "3 filters");
    }
}
