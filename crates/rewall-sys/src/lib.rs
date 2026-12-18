//! Envoltorio de la API de Windows: el único crate de ReWALL con `unsafe`.
//!
//! Aquí vivirán la lectura (fase 1) y la escritura (fase 3) de WFP, los eventos de red, las
//! rutas NT, la versión y la firma de los archivos, los servicios, el registro y `LiveProbe`
//! (el `SystemProbe` real). Reglas (ver `CLAUDE.md`, "Convenciones"):
//!
//! - Cada bloque `unsafe` lleva un comentario `// SAFETY:` que explica por qué es correcto.
//! - Los handles y la memoria de WFP se liberan con `Drop` (`FwpmEngineClose0`,
//!   `FwpmFreeMemory0`), nunca a mano.
//! - Hacia fuera solo se exponen tipos seguros de `rewall-model`.
//!
//! De momento está vacío: el código del prototipo `wfp-read` se porta en el prompt 11.
