//! Iconos de `assets/logo/` (R43): los genera `scripts/logo` y aquí se leen sin él, byte a byte,
//! como los leería Windows.

use std::collections::BTreeMap;
use std::path::PathBuf;

const LADOS: [u32; 8] = [16, 20, 24, 32, 40, 48, 64, 256];
const BANDEJA: [&str; 3] = [
    "bandeja-activo.ico",
    "bandeja-bloqueos.ico",
    "bandeja-parado.ico",
];

/// Los datos de cada imagen de un `.ico`, por su lado.
fn leer(nombre: &str) -> BTreeMap<u32, Vec<u8>> {
    let ruta = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../assets/logo")
        .join(nombre);
    let b = std::fs::read(&ruta).unwrap_or_else(|e| panic!("{}: {e}", ruta.display()));
    assert_eq!(b[..4], [0, 0, 1, 0], "{nombre}: no es un .ico");
    let mut imagenes = BTreeMap::new();
    for e in b[6..].chunks(16).take(usize::from(u16_en(&b, 4))) {
        let lado = if e[0] == 0 { 256 } else { u32::from(e[0]) };
        assert_eq!(e[0], e[1], "{nombre}: {lado} px no es cuadrado");
        assert_eq!(u16_en(e, 6), 32, "{nombre}: {lado} px no es de 32 bits");
        let (largo, inicio) = (u32_en(e, 8) as usize, u32_en(e, 12) as usize);
        let datos = b[inicio..inicio + largo].to_vec();
        assert!(
            imagenes.insert(lado, datos).is_none(),
            "{nombre}: {lado} px está dos veces"
        );
    }
    imagenes
}

fn u16_en(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn u32_en(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// Opacidad de cada píxel de un mapa de bits de 32 bits.
fn opacidad(datos: &[u8], lado: u32) -> Vec<u8> {
    let pixeles = &datos[40..40 + (lado * lado * 4) as usize];
    pixeles.chunks(4).map(|p| p[3]).collect()
}

#[test]
fn cada_icono_lleva_todos_los_tamanos() {
    for nombre in ["rewall.ico"].iter().chain(&BANDEJA) {
        let imagenes = leer(nombre);
        let lados: Vec<u32> = imagenes.keys().copied().collect();
        assert_eq!(lados, LADOS, "{nombre}");
        for (lado, datos) in imagenes {
            // La cabecera de cada imagen dice el mismo tamaño que el índice.
            let real = if lado == 256 {
                assert_eq!(&datos[..8], b"\x89PNG\r\n\x1a\n", "{nombre}: 256 px");
                u32::from_be_bytes([datos[16], datos[17], datos[18], datos[19]])
            } else {
                assert_eq!(u32_en(&datos, 0), 40, "{nombre}: {lado} px");
                assert_eq!(u32_en(&datos, 8), lado * 2, "{nombre}: {lado} px");
                let mascara = lado.div_ceil(32) * 4 * lado;
                let largo = 40 + lado * lado * 4 + mascara;
                assert_eq!(datos.len(), largo as usize, "{nombre}: {lado} px");
                let visibles = opacidad(&datos, lado).iter().filter(|a| **a > 127).count();
                assert!(
                    visibles * 3 > (lado * lado) as usize,
                    "{nombre}: {lado} px está casi vacío"
                );
                u32_en(&datos, 4)
            };
            assert_eq!(real, lado, "{nombre}");
        }
    }
}

/// R43: quien no distingue los colores también tiene que ver el estado en la bandeja. Se compara
/// solo la silueta, sin ningún color.
#[test]
fn los_estados_de_la_bandeja_no_se_distinguen_solo_por_el_color() {
    let iconos = BANDEJA.map(leer);
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        for lado in LADOS.into_iter().filter(|l| *l < 256) {
            let (x, y) = (
                opacidad(&iconos[a][&lado], lado),
                opacidad(&iconos[b][&lado], lado),
            );
            let distintos = x.iter().zip(&y).filter(|(x, y)| x.abs_diff(**y) > 127);
            let distintos = distintos.count();
            // El 5 % del icono: 13 de los 256 píxeles a 16 px.
            assert!(
                distintos * 20 >= (lado * lado) as usize,
                "{} y {} a {lado} px: solo cambian {distintos} píxeles",
                BANDEJA[a],
                BANDEJA[b]
            );
        }
    }
}
