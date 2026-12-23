//! Con qué se arranca `rewall-ui.exe`. Cualquier programa del usuario puede arrancarlo con lo que quiera
//! (N2): lo único que puede pedirle a la ventana es un bloqueo por su número, que se valida.

use std::ffi::OsStr;

use rewall_ipc::BlockId;

/// La orden que abre la ventana.
pub const WINDOW: &str = "--window";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// El icono de bandeja. También lo que añade COM al arrancar el programa para un clic en un aviso.
    Tray,
    /// Arranca y sale.
    Check,
    /// La ventana, con un bloqueo ya elegido o sin él.
    Window(Option<BlockId>),
    /// Una ventana pedida con algo que no es un número de bloqueo.
    Refused,
}

pub fn start<A: AsRef<OsStr>>(args: impl IntoIterator<Item = A>) -> Start {
    let mut args = args.into_iter();
    let Some(first) = args.next() else {
        return Start::Tray;
    };
    if first.as_ref() == "--check" {
        return Start::Check;
    }
    if first.as_ref() != WINDOW {
        return Start::Tray;
    }
    match (args.next(), args.next()) {
        (None, _) => Start::Window(None),
        (Some(id), None) => {
            block_id(id.as_ref()).map_or(Start::Refused, |id| Start::Window(Some(id)))
        }
        _ => Start::Refused,
    }
}

/// Solo cifras: ni signos, ni espacios, ni más de las que caben en el número.
pub fn block_id(text: &OsStr) -> Option<BlockId> {
    let text = text.to_str()?;
    if text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().map(BlockId)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(args: &[&str]) -> Start {
        start(args)
    }

    #[test]
    fn sin_nada_o_con_lo_de_com_es_la_bandeja() {
        assert_eq!(of(&[]), Start::Tray);
        assert_eq!(of(&["-Embedding"]), Start::Tray);
        assert_eq!(of(&["-ToastActivated"]), Start::Tray);
        assert_eq!(of(&["--check"]), Start::Check);
    }

    #[test]
    fn la_ventana_admite_solo_un_numero_de_bloqueo() {
        assert_eq!(of(&["--window"]), Start::Window(None));
        assert_eq!(of(&["--window", "12"]), Start::Window(Some(BlockId(12))));
        let max = u64::MAX.to_string();
        assert_eq!(
            of(&["--window", &max]),
            Start::Window(Some(BlockId(u64::MAX)))
        );
        for bad in [
            "",
            "-1",
            "+1",
            "1.5",
            " 1",
            "1 ",
            "0x1",
            "abc",
            r"C:\x",
            "18446744073709551616",
            "000000000000000000001",
        ] {
            assert_eq!(of(&["--window", bad]), Start::Refused, "{bad:?}");
        }
        assert_eq!(of(&["--window", "1", "2"]), Start::Refused);
    }
}
