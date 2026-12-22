//! Los topes del protocolo. Lo que admiten los tipos cabe en ellos: un programa no se libra de una
//! explicación ni de un aviso por tener la ruta más larga que deja Windows.

/// La ruta más larga que admite Windows, en unidades UTF-16.
pub const MAX_PROGRAM_PATH_UNITS: usize = 32_767;

/// El saludo: un número.
pub const MAX_HELLO_BYTES: usize = 1024;

/// Una petición. Lo único grande que lleva es la ruta de un programa: 3 bytes por unidad UTF-16
/// como mucho, unos 96 KiB.
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;

/// Una respuesta o un aviso. Un diagnóstico normal ocupa unos pocos KiB; uno con rutas larguísimas,
/// que repite en varios campos, no llega a 1 MiB.
pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Un texto (UTF-8, ya sin los escapes de JSON): cabe la ruta más larga de Windows.
pub const MAX_TEXT_BYTES: usize = 96 * 1024;

/// Los elementos de una lista o los campos de un objeto. La más larga es el `ALE_APP_ID` de un
/// filtro, que viaja byte a byte: la ruta más larga en UTF-16, con su cero final.
pub const MAX_LIST_ITEMS: usize = 2 * (MAX_PROGRAM_PATH_UNITS + 1);

/// Los niveles de listas y objetos. Una respuesta normal no llega a 15.
pub const MAX_DEPTH: usize = 32;

const _: () = assert!(MAX_TEXT_BYTES >= 3 * MAX_PROGRAM_PATH_UNITS);
const _: () = assert!(MAX_REQUEST_BYTES > MAX_TEXT_BYTES);
