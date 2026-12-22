//! Un cambio no se puede atender sin haber verificado al cliente (R30, W1).

use super::*;
use crate::{ChangeRequest, IpcError, Request, UnverifiedChange, VerifiedClient, client, server};

/// En el servicio, el tipo que da la verificación de `rewall-sys`.
struct TestUi;
impl VerifiedClient for TestUi {}

fn read(body: &str) -> Result<Option<Request>, IpcError> {
    server::read_request(&mut Cursor::new(frame(body)))
}

fn change(request: Option<Request>) -> UnverifiedChange {
    match request {
        Some(Request::Change(change)) => change,
        other => panic!("{other:?}"),
    }
}

#[test]
fn los_cambios_van_y_vuelven() {
    for sent in [
        ChangeRequest::Mute { program: java() },
        ChangeRequest::Unmute { program: java() },
    ] {
        let mut pipe = Vec::new();
        client::send_change(&mut pipe, &sent).unwrap();
        let read = server::read_request(&mut Cursor::new(pipe)).unwrap();
        assert_eq!(change(read).authorize(&TestUi), sent);
    }
}

#[test]
fn un_cambio_no_se_cuela_como_consulta() {
    for body in [
        r#"{"query":{"mute":{"program":"x"}}}"#,
        r#"{"change":"status"}"#,
        r#"{"query":"status","change":{"mute":{"program":"x"}}}"#,
        r#"{"mute":{"program":"x"}}"#,
        r#"[{"query":"status"}]"#,
    ] {
        let error = read(body).unwrap_err();
        assert!(
            matches!(error, IpcError::Malformed { .. }),
            "{body}: {error:?}"
        );
    }
}

#[test]
fn sin_verificar_no_se_ve_que_pide() {
    let request = read(r#"{"change":{"mute":{"program":"SECRETO"}}}"#).unwrap();
    assert_eq!(format!("{request:?}"), "Some(Change(UnverifiedChange))");
}

/// Permitir tráfico es de la fase 3: aquí no hay ni rastro de ello.
#[test]
fn solo_se_puede_silenciar_y_dejar_de_silenciar() {
    for kind in ["allow", "permit", "block", "delete", "hard_permit"] {
        let body = format!(r#"{{"change":{{"{kind}":{{"program":"x"}}}}}}"#);
        assert!(
            matches!(read(&body), Err(IpcError::Malformed { .. })),
            "{body}"
        );
    }
    assert!(read(r#"{"change":{"mute":{"program":"x"}}}"#).is_ok());
}
