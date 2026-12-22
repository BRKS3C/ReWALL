//! El primer mensaje: los dos lados dicen su versión del protocolo.

use rewall_model::Lang;

use super::*;
use crate::{IpcError, MAX_HELLO_BYTES, PROTOCOL_VERSION, client, server};

fn hello(version: u64) -> Vec<u8> {
    frame(&format!(r#"{{"protocol":{version}}}"#))
}

const OURS: u64 = PROTOCOL_VERSION as u64;

#[test]
fn con_la_misma_version_se_entienden() {
    let mut to_server = Duplex::new(hello(OURS));
    server::handshake(&mut to_server).unwrap();
    assert_eq!(to_server.output, hello(OURS));

    let mut to_client = Duplex::new(to_server.output);
    client::handshake(&mut to_client).unwrap();
    assert_eq!(to_client.output, hello(OURS));
}

#[test]
fn con_otra_version_los_dos_lo_saben() {
    for theirs in [0, OURS + 1, u64::from(u32::MAX)] {
        // El servicio contesta con la suya antes de colgar: el cliente tiene que poder decirlo.
        let mut to_server = Duplex::new(hello(theirs));
        let error = server::handshake(&mut to_server).unwrap_err();
        assert!(
            matches!(error, IpcError::VersionMismatch { ours, theirs: t }
                if ours == PROTOCOL_VERSION && u64::from(t) == theirs),
            "{error:?}"
        );
        assert_eq!(to_server.output, hello(OURS));

        let error = client::handshake(&mut Duplex::new(hello(theirs))).unwrap_err();
        assert!(
            matches!(error, IpcError::VersionMismatch { .. }),
            "{error:?}"
        );
        assert!(error.text(Lang::Es).contains("actualiza ReWALL"));
        assert!(error.text(Lang::En).contains("update ReWALL"));
    }
}

/// Una versión futura puede añadir algo a su saludo: hay que poder decirle que no coincide, no que
/// no se le entiende.
#[test]
fn el_saludo_de_otra_version_con_mas_campos_se_entiende() {
    let future = frame(r#"{"app":{"name":"rewall-ui"},"protocol":99,"features":["x"]}"#);
    let error = server::handshake(&mut Duplex::new(future)).unwrap_err();
    assert!(
        matches!(error, IpcError::VersionMismatch { theirs: 99, .. }),
        "{error:?}"
    );
}

#[test]
fn un_saludo_que_no_lo_es_no_tiene_respuesta() {
    for body in [
        "{}",
        "1",
        "null",
        r#"{"protocol":-1}"#,
        r#"{"protocol":"1"}"#,
        r#"{"protocol":4294967296}"#,
        r#"{"protocol":1,"protocol":1}"#,
        r#"{"query":"status"}"#,
    ] {
        let mut channel = Duplex::new(frame(body));
        let error = server::handshake(&mut channel).unwrap_err();
        assert!(
            matches!(error, IpcError::Malformed { .. }),
            "{body}: {error:?}"
        );
        assert!(channel.output.is_empty(), "{body}");
    }
}

#[test]
fn el_saludo_tiene_el_tope_mas_bajo() {
    let mut channel = Duplex::new(frame(&" ".repeat(MAX_HELLO_BYTES + 1)));
    let error = server::handshake(&mut channel).unwrap_err();
    assert!(
        matches!(error, IpcError::TooLarge { max } if max == MAX_HELLO_BYTES),
        "{error:?}"
    );
}

#[test]
fn si_el_otro_cuelga_sin_saludar_se_dice() {
    let error = client::handshake(&mut Duplex::new(Vec::new())).unwrap_err();
    assert!(matches!(error, IpcError::Closed), "{error:?}");
    let error = server::handshake(&mut Duplex::new(Vec::new())).unwrap_err();
    assert!(matches!(error, IpcError::Closed), "{error:?}");
}
