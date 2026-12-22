//! JSON roto, muy anidado, enorme o con campos de más, y rutas que no lo son.

use super::*;
use crate::{
    BadProgramPath, IpcError, Limit, MAX_DEPTH, MAX_LIST_ITEMS, MAX_PROGRAM_PATH_UNITS,
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_TEXT_BYTES, PageLimit, Request, Response, client,
    server,
};

fn request(body: &[u8]) -> Result<Option<Request>, IpcError> {
    server::read_request(&mut Cursor::new(frame_bytes(body)))
}

fn response(body: &str) -> Result<Response, IpcError> {
    client::read_response(&mut Cursor::new(frame(body)))
}

#[track_caller]
fn over(result: Result<Response, IpcError>, limit: Limit) {
    match result {
        Err(IpcError::OverLimit(l)) if l == limit => {}
        other => panic!("{limit:?}: {other:?}"),
    }
}

#[test]
fn json_roto_o_con_algo_de_mas() {
    let bodies: [&[u8]; 18] = [
        b" ",
        b"{",
        b"{\"query\":",
        b"{\"query\":\"status\"",
        b"{\"query\":\"status\"} x",
        b"{\"query\":\"status\"}{\"query\":\"status\"}",
        b"{\"query\":\"status\",}",
        b"{\"query\":\"statu\"}",
        b"{\"query\":\"\xff\"}",
        b"\xef\xbb\xbf{\"query\":\"status\"}",
        b"{\"query\":\"\\ud800\"}",
        b"{\"query\":\"status\"}\0",
        b"{\"query\":{\"history\":{\"from\":null,\"limit\":10,\"user\":\"S-1-5-18\"}}}",
        b"{\"query\":{\"history\":{\"limit\":10,\"limit\":10}}}",
        b"{\"query\":{\"history\":{\"from\":-1,\"limit\":10}}}",
        b"{\"query\":{\"history\":{\"from\":null}}}",
        b"{\"query\":{\"explain\":{\"program\":\"x\",\"transport\":\"tcp\",\"to\":null,\"open\":true}}}",
        b"{\"query\":{\"explain\":{\"program\":\"x\",\"transport\":\"tcp\",\"to\":{\"addr\":\"servidor\",\"port\":1}}}}",
    ];
    for body in bodies {
        let shown = String::from_utf8_lossy(body);
        match request(body) {
            Err(IpcError::Malformed { .. }) => {}
            other => panic!("{shown}: {other:?}"),
        }
    }
}

#[test]
fn una_respuesta_con_campos_de_mas_tampoco_vale() {
    for body in [
        r#"{"history":{"entries":[],"next":null,"skipped":0,"x":1}}"#,
        r#"{"done":null,"x":1}"#,
        r#"{"refused":{"not_allowed":{"x":1}}}"#,
        r#""allowed""#,
    ] {
        assert!(
            matches!(response(body), Err(IpcError::Malformed { .. })),
            "{body}: {:?}",
            response(body)
        );
    }
}

#[test]
fn muy_anidado() {
    for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
        let nested = |n: usize| format!("{}1{}", open.repeat(n), close.repeat(n));
        // En el tope se lee entero y se ve que no es una respuesta; con uno más, ni eso.
        assert!(matches!(
            response(&nested(MAX_DEPTH)),
            Err(IpcError::Malformed { .. })
        ));
        over(response(&nested(MAX_DEPTH + 1)), Limit::Depth);
        // Tan hondo como quepa, y sin cerrar: ni se desborda la pila ni se queda pensando.
        let deep = open.repeat(MAX_RESPONSE_BYTES / open.len());
        over(response(&deep), Limit::Depth);
        let deep = open.repeat(MAX_REQUEST_BYTES / open.len());
        assert!(matches!(
            request(deep.as_bytes()),
            Err(IpcError::OverLimit(Limit::Depth))
        ));
    }
}

#[test]
fn las_listas_y_los_textos_tienen_tope() {
    // En cualquier sitio, también en un campo que no se conoce.
    let list = |n: usize| format!("[{}]", vec!["0"; n].join(","));
    assert!(matches!(
        response(&list(MAX_LIST_ITEMS)),
        Err(IpcError::Malformed { .. })
    ));
    over(response(&list(MAX_LIST_ITEMS + 1)), Limit::List);
    let fields = |n: usize| format!("{{{}}}", vec![r#""a":0"#; n].join(","));
    over(response(&fields(MAX_LIST_ITEMS + 1)), Limit::List);

    let text = |n: usize| "x".repeat(n);
    assert!(matches!(
        response(&format!("[\"{}\"]", text(MAX_TEXT_BYTES))),
        Err(IpcError::Malformed { .. })
    ));
    over(
        response(&format!("[\"{}\"]", text(MAX_TEXT_BYTES + 1))),
        Limit::Text,
    );
    over(
        response(&format!("{{\"{}\":1}}", text(MAX_TEXT_BYTES + 1))),
        Limit::Text,
    );
    // Se cuenta el texto, no cómo va escrito: `\u0041` es una letra.
    assert!(matches!(
        response(&format!("[\"{}\"]", r"\u0041".repeat(MAX_TEXT_BYTES))),
        Err(IpcError::Malformed { .. })
    ));
}

/// Quien escribe aplica los mismos topes: no manda lo que el otro lado va a rechazar.
#[test]
fn el_servicio_no_manda_lo_que_el_cliente_no_leeria() {
    let mut out = Vec::new();
    let mut send = |edit: &dyn Fn(&mut Diagnosis)| {
        let mut diagnosis = full_diagnosis();
        edit(&mut diagnosis);
        server::send_response(&mut out, &Response::Explanation(Box::new(diagnosis))).unwrap_err()
    };

    let error = send(&|d| d.program.name = Some("x".repeat(MAX_TEXT_BYTES + 1)));
    assert!(
        matches!(error, IpcError::OverLimit(Limit::Text)),
        "{error:?}"
    );
    let error = send(&|d| d.notes = vec![Note::Callout; MAX_LIST_ITEMS + 1]);
    assert!(
        matches!(error, IpcError::OverLimit(Limit::List)),
        "{error:?}"
    );
    let error = send(&|d| {
        let mut value = ConditionValue::Empty;
        for _ in 0..MAX_DEPTH {
            value = ConditionValue::Range {
                low: Box::new(value),
                high: Box::new(ConditionValue::Empty),
            };
        }
        d.filter.as_mut().unwrap().conditions[0].value = value;
    });
    assert!(
        matches!(error, IpcError::OverLimit(Limit::Depth)),
        "{error:?}"
    );
    let error = send(&|d| {
        d.actions = vec![
            Action::ChangeFirewallRule {
                rule_name: "x".repeat(MAX_TEXT_BYTES),
            };
            MAX_RESPONSE_BYTES / MAX_TEXT_BYTES + 1
        ];
    });
    assert!(matches!(error, IpcError::TooLarge { .. }), "{error:?}");
    // Y no deja nada a medias.
    assert!(out.is_empty());
}

/// Un error no repite lo que ha mandado el otro lado: acabaría en un registro o en la pantalla.
#[test]
fn los_errores_no_repiten_lo_recibido() {
    let body = format!(r#"{{"SECRETO\u001b[2J{}":1}}"#, "x".repeat(50_000));
    let error = request(body.as_bytes()).unwrap_err();
    for shown in [format!("{error}"), format!("{error:?}")] {
        assert!(!shown.contains("SECRETO"), "{shown}");
        assert!(shown.len() < 300, "{shown}");
    }
}

#[test]
fn una_ruta_es_solo_texto_con_tope() {
    for (path, why) in [
        (String::new(), BadProgramPath::Empty),
        ("a\0b".into(), BadProgramPath::Control),
        ("a\nb".into(), BadProgramPath::Control),
        (
            "x".repeat(MAX_PROGRAM_PATH_UNITS + 1),
            BadProgramPath::TooLong,
        ),
        // Dos unidades UTF-16 cada una.
        (
            "😀".repeat(MAX_PROGRAM_PATH_UNITS / 2 + 1),
            BadProgramPath::TooLong,
        ),
    ] {
        assert_eq!(ProgramPath::new(path.clone()), Err(why));
        let json = serde_json::to_string(&path).unwrap();
        let body = format!(r#"{{"change":{{"mute":{{"program":{json}}}}}}}"#);
        assert!(matches!(
            request(body.as_bytes()),
            Err(IpcError::Malformed { .. })
        ));
    }
    // No se interpreta: una ruta de red o relativa es un texto como otro.
    for path in [r"\\servidor\recurso\x.exe", r"..\x.exe", "C:x.exe", "NUL"] {
        assert_eq!(ProgramPath::new(path).unwrap().as_text(), path);
    }
}

/// Lo que admiten los tipos cabe en una petición: ningún programa se libra por tener una ruta larga.
#[test]
fn la_ruta_mas_larga_cabe_en_una_peticion() {
    for c in ["\u{ffff}", "\\", "\"", "😀"] {
        let units = c.encode_utf16().count();
        let path = c.repeat(MAX_PROGRAM_PATH_UNITS / units);
        let program = ProgramPath::new(path).unwrap();
        let sent = crate::ChangeRequest::Unmute { program };
        let mut pipe = Vec::new();
        client::send_change(&mut pipe, &sent).unwrap();
        assert!(server::read_request(&mut Cursor::new(pipe)).is_ok());
    }
}

/// Y el `ALE_APP_ID` más largo de un filtro, que viaja byte a byte, cabe en una lista.
#[test]
fn el_app_id_mas_largo_cabe_en_una_respuesta() {
    let path = "ñ".repeat(MAX_PROGRAM_PATH_UNITS);
    let mut diagnosis = full_diagnosis();
    diagnosis.program.nt_path = Some(path.clone());
    diagnosis.program.path = Some(path.clone());
    diagnosis.query = Some(Query::outbound_tcp(path.clone()));
    diagnosis.filter.as_mut().unwrap().conditions[0].value = ConditionValue::Blob(
        path.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect(),
    );
    let sent = Response::Explanation(Box::new(diagnosis));
    let mut pipe = Vec::new();
    server::send_response(&mut pipe, &sent).unwrap();
    assert_eq!(client::read_response(&mut Cursor::new(pipe)).unwrap(), sent);
}

#[test]
fn el_limite_de_una_pagina_tiene_tope() {
    assert!(PageLimit::new(0).is_none());
    assert!(PageLimit::new(PageLimit::MAX.get() + 1).is_none());
    assert_eq!(PageLimit::new(7).unwrap().get(), 7);
    for limit in ["0", "101", "65536", "-1", "1.5", "null"] {
        let body = format!(r#"{{"query":{{"history":{{"from":null,"limit":{limit}}}}}}}"#);
        assert!(
            matches!(request(body.as_bytes()), Err(IpcError::Malformed { .. })),
            "{limit}"
        );
    }
}
