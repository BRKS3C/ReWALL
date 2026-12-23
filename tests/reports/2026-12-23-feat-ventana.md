# Informe de tests — feat/ventana

- **Fecha**: 2026-12-23
- **Rama**: `feat/ventana`
- **Commit probado**: `626f74a`
- **Qué cambia**: la ventana mínima de solo lectura (D18) en Slint: lista de bloqueos, explicación,
  silenciar, «Acerca de», «Ver por qué» en el aviso y «Abrir ReWALL» en la bandeja.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts\check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | El código que genera Slint permite `unwrap_used` solo en su módulo |
| `cargo test --workspace` | ✅ | 847 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 81 pasan, 0 fallan. Una primera pasada falló en un test normal de textos (una palabra de la ayuda de desarrollo parecía español); se cambió el programa y se repitió entera |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | ✅ | Nuevas: `slint`, `slint-build` y `raw-window-handle`. 567 paquetes y 7 avisos, todos de «sin mantenimiento»; en Windows solo entran `chrono` (vía Slint) y `pin-utils` (compilación). Ninguno es una vulnerabilidad. Sin licencias de copyleft: Slint, con la *Royalty-free 2.0* |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | `gate` 0. Dos hallazgos bajos, arreglados con test y revisados otra vez (`gate` 0, sin hallazgos) |
| Sin restos de los tests en WFP | ✅ | 0 (y 0 certificados, pipe, servicio, interfaz y recogida) |
| Prueba manual | ✅ | Ver abajo |

## Tests nuevos o modificados

- `rewall-ui`, `browse/tests.rs`: qué se enseña en cada caso, orden, búsqueda, páginas, servicio parado,
  historial vacío, silenciar, y que la explicación dice lo mismo que la consola.
- `args.rs`, `single.rs`, `palette.rs` (contraste de los dos temas y contraste alto),
  `servicio_falso.rs` (historial, dejar de silenciar y servicio ocupado).
- `rewall-sys`: la ventana oculta, las horas y que la imagen propia no pasa por un enlace.

**Tests existentes cambiados**, porque el prompt 32 cambia lo que hace el programa (aprobado por el
usuario el 2026-12-23):

- `solo_hay_boton_de_silenciar_…` (ahora `los_botones_y_el_clic_no_llevan_datos_de_fuera`): el aviso lleva
  además «Ver por qué», y un resumen abre la ventana (`launch="show"`).
- `abrir_esta_desactivado_hasta_que_haya_ventana_…` (ahora `abrir_y_salir_estan_activados_…`).

## Seguridad

- No crea, borra ni desactiva objetos WFP, ni toca filtros ajenos, ni cambia `remove-all`.
- Desde la ventana se silencia y se deja de silenciar; el servicio lo sigue aceptando solo de la
  interfaz instalada (R30). Nada deja pasar tráfico.

## Prueba manual (Windows 11, 100 %, servicio instalado y quitado al acabar)

- «Ver por qué» del aviso, con la bandeja abierta y cerrada: abre delante y con ese bloqueo; desde
  esa ventana se silencia.
- Clic en el icono, segunda ventana (elige el bloqueo en la primera), argumento no válido (no abre).
- Teclado: flechas, Tab, Espacio en silenciar y en los detalles; árbol de UI Automation.
- Claro y oscuro en caliente, dibujo por CPU, 200 % (`SLINT_SCALE_FACTOR`), inglés y contraste alto
  (ayuda de desarrollo).
- DLL de la ventana: solo de Windows y del controlador (más la de Windhawk, que entra en todo).
- Memoria: ventana 83 MB (29 por CPU); bandeja 14,5 MB (2,8 privados).

**Sin probar**: Windows 10, una máquina sin OpenGL de verdad, Windows en inglés, el contraste alto y el
200 % de Windows (solo simulados) y un lector de pantalla real.

## Problemas encontrados

- Seguridad, bajo: la bandeja lanzaba la ventana con `current_exe`, que conserva el enlace por el que
  se lanzó ella (D26). Ahora lanza el archivo en marcha.
- Seguridad, bajo: cada aviso releía el historial sin pausa y un «ocupado» salía como «no responde».
- Probando: abrir la ventana mientras otra arrancaba o se cerraba podía no abrir nada; las filas
  repetían el ejecutable y recortaban el título; barra horizontal al 200 %; sin foco inicial.

## Veredicto

**Se fusiona**: el usuario dio por bueno el aspecto el 2026-12-23.
