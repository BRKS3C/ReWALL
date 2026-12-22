//! Lo que ve el usuario, en los dos idiomas (R42).

use rewall_model::Lang;

use super::*;
use crate::{BadProgramPath, IpcError, Limit, Refusal};

#[test]
fn cada_motivo_tiene_su_texto_en_los_dos_idiomas() {
    let errors = [
        IpcError::Io(io::ErrorKind::BrokenPipe.into()),
        IpcError::Closed,
        IpcError::Empty,
        IpcError::TooLarge { max: 1024 },
        IpcError::Truncated,
        IpcError::Malformed { line: 1, column: 2 },
        IpcError::OverLimit(Limit::Text),
        IpcError::OverLimit(Limit::List),
        IpcError::OverLimit(Limit::Depth),
        IpcError::VersionMismatch { ours: 1, theirs: 2 },
    ];
    let paths = [
        BadProgramPath::Empty,
        BadProgramPath::TooLong,
        BadProgramPath::Control,
    ];
    let texts = |lang: Lang| -> Vec<String> {
        let errors = errors.iter().map(|e| e.text(lang));
        let refusals = Refusal::examples().into_iter().map(|r| r.text(lang));
        let paths = paths.iter().map(|p| p.text(lang).to_owned());
        errors.chain(refusals).chain(paths).collect()
    };
    let (es, en) = (texts(Lang::Es), texts(Lang::En));
    for (es, en) in es.iter().zip(&en) {
        assert!(!es.is_empty() && !en.is_empty());
        assert_ne!(es, en);
        // Van detrás de dos puntos.
        assert!(!es.ends_with('.') && !en.ends_with('.'), "{es} / {en}");
    }
    // Y ninguno se confunde con otro.
    for texts in [es, en] {
        let distinct: std::collections::BTreeSet<_> = texts.iter().collect();
        assert_eq!(distinct.len(), texts.len(), "{texts:#?}");
    }
}
