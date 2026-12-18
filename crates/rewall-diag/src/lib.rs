//! Motor de diagnóstico de ReWALL: explica por qué un programa no tiene red (evento de descarte
//! y simulador de arbitraje) y quién es el dueño del filtro. Rust puro: pregunta al sistema solo
//! a través de `rewall_model::SystemProbe`. Se implementa desde el prompt 07.

#![forbid(unsafe_code)]
