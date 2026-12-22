//! La trama: longitud `u32` *little-endian* y cuerpo, con el tope mirado antes de leer nada.

use super::*;
use crate::frame::{read_frame, write_frame};
use crate::{IpcError, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};

#[test]
fn la_longitud_va_delante_en_little_endian() {
    let mut out = Vec::new();
    write_frame(&mut out, &"x".repeat(0x0102), MAX_REQUEST_BYTES).unwrap();
    // El cuerpo es JSON: el texto entre comillas.
    assert_eq!(out[..5], [0x04, 0x01, 0, 0, b'"']);
    assert_eq!(out.len(), 4 + 0x0104);
}

#[test]
fn varias_tramas_seguidas_se_leen_una_a_una() {
    let mut input = Cursor::new([frame("uno"), frame("dos")].concat());
    assert_eq!(read_frame(&mut input, 8).unwrap().unwrap(), b"uno");
    assert_eq!(read_frame(&mut input, 8).unwrap().unwrap(), b"dos");
    assert!(read_frame(&mut input, 8).unwrap().is_none());
}

#[test]
fn una_trama_vacia_es_un_error() {
    let error = read_frame(&mut Cursor::new(frame("")), 8).unwrap_err();
    assert!(matches!(error, IpcError::Empty), "{error:?}");
}

/// Un lector que solo da la longitud: leer más es haberse creído el tamaño.
struct OnlyHeader(Option<[u8; 4]>);

impl Read for OnlyHeader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let header = self.0.take().expect("no se lee nada tras la longitud");
        buf[..4].copy_from_slice(&header);
        Ok(4)
    }
}

#[test]
fn mas_larga_que_el_tope_no_se_empieza_a_leer() {
    for (len, max) in [
        (9u32, 8usize),
        (u32::MAX, MAX_RESPONSE_BYTES),
        (0x8000_0000, MAX_REQUEST_BYTES),
    ] {
        let error = read_frame(&mut OnlyHeader(Some(len.to_le_bytes())), max).unwrap_err();
        assert!(
            matches!(error, IpcError::TooLarge { max: m } if m == max),
            "{error:?}"
        );
    }
    // Justo en el tope, sí.
    let body = "x".repeat(8);
    assert_eq!(
        read_frame(&mut Cursor::new(frame(&body)), 8)
            .unwrap()
            .unwrap(),
        body.as_bytes()
    );
}

#[test]
fn una_trama_que_no_llega_entera_es_un_error() {
    let whole = frame("hola");
    for cut in 1..whole.len() {
        let error = read_frame(&mut Cursor::new(&whole[..cut]), 8).unwrap_err();
        assert!(matches!(error, IpcError::Truncated), "{cut}: {error:?}");
    }
}

/// Da los bytes de uno en uno, con interrupciones, y apunta el hueco más grande que le ofrecen.
struct Slow {
    data: Cursor<Vec<u8>>,
    interrupt: bool,
    largest: usize,
}

impl Read for Slow {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.interrupt = !self.interrupt;
        if self.interrupt {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.largest = self.largest.max(buf.len());
        let n = buf.len().min(1);
        self.data.read(&mut buf[..n])
    }
}

#[test]
fn llega_a_trozos_y_se_junta() {
    let mut slow = Slow {
        data: Cursor::new(frame("hola")),
        interrupt: false,
        largest: 0,
    };
    assert_eq!(read_frame(&mut slow, 8).unwrap().unwrap(), b"hola");
}

/// En un pipe, pedir más de lo que ha mandado el otro lado es quedarse esperando.
#[test]
fn tras_el_ultimo_byte_no_se_pide_mas() {
    struct Exact(Cursor<Vec<u8>>);
    impl Read for Exact {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.0.read(buf)?;
            assert!(n > 0, "se quedaría esperando");
            Ok(n)
        }
    }
    let body = "x".repeat(100_000);
    let mut exact = Exact(Cursor::new(frame(&body)));
    let read = read_frame(&mut exact, MAX_REQUEST_BYTES).unwrap().unwrap();
    assert_eq!(read, body.as_bytes());
}

#[test]
fn anunciar_mucho_y_mandar_poco_no_reserva_memoria() {
    let mut data = u32::try_from(MAX_RESPONSE_BYTES)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    data.extend_from_slice(b"{}");
    let mut slow = Slow {
        data: Cursor::new(data),
        interrupt: false,
        largest: 0,
    };
    let error = read_frame(&mut slow, MAX_RESPONSE_BYTES).unwrap_err();
    assert!(matches!(error, IpcError::Truncated), "{error:?}");
    assert!(slow.largest <= 64 * 1024, "{}", slow.largest);
}

#[test]
fn un_fallo_del_transporte_se_cuenta_como_tal() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::TimedOut.into())
        }
    }
    let error = read_frame(&mut Broken, 8).unwrap_err();
    assert!(
        matches!(&error, IpcError::Io(e) if e.kind() == io::ErrorKind::TimedOut),
        "{error:?}"
    );
}

#[test]
fn lo_que_no_cabe_no_se_escribe_a_medias() {
    let mut out = Vec::new();
    // Con las comillas, 9 bytes.
    let error = write_frame(&mut out, &"x".repeat(7), 8).unwrap_err();
    assert!(matches!(error, IpcError::TooLarge { max: 8 }), "{error:?}");
    assert!(out.is_empty());
    write_frame(&mut out, &"x".repeat(6), 8).unwrap();
    assert_eq!(out, frame("\"xxxxxx\""));
}

/// Cada mensaje va en una sola escritura: en un pipe, dos hilos no mezclan sus tramas.
#[test]
fn cada_mensaje_es_una_sola_escritura() {
    struct Count(usize);
    impl Write for Count {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0 += 1;
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    write_frame(&mut count, &entry(1), MAX_RESPONSE_BYTES).unwrap();
    assert_eq!(count.0, 1);
}
