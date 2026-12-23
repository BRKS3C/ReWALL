# Informe de tests — feat/servicio-avisos

- **Fecha**: 2026-12-23
- **Rama**: `feat/servicio-avisos`
- **Commit probado**: `e13161c`
- **Qué cambia**: el servicio decide cuándo avisar de un bloqueo (`alerts` y `desk`, D28) y explica
  primero los programas instalados (`Protected`). Todavía no entrega los avisos a nadie.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts\check.ps1`, código 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--features admin-tests` |
| `cargo test --workspace` | ✅ | 708 pasan, 0 fallan, 0 ignorados |
| Tests de administrador (`admin/`) | ✅ | 72 pasan, 0 fallan. Se pasaron antes y después del arreglo de la revisión |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | `gate` 0 con 3 hallazgos bajos, arreglados; segunda pasada, `gate` 0 sin hallazgos. Ver abajo |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias de los tests (WFP, certificados, named pipe, servicio y recogida de eventos) |
| Prueba manual | ✅ | antes de programar, el servicio de `main` instalado 21 min: 0 entradas en el historial y 289 eventos de WFP, todos ruido; desinstalado sin restos y con la recogida como estaba |

## Revisión de seguridad

Puntos de `CLAUDE.md` que tocaba: datos de fuera (rutas y editores de los eventos), el servicio y
quién silencia. Sin `unsafe` nuevo, sin escribir en WFP y sin scripts nuevos. `tests/admin/**` no
entra en el paquete: `avisos.rs` se leyó aparte.

| Hallazgo (todos bajos) | Arreglo |
| --- | --- |
| La inundación de un usuario borraba lo que se recordaba sin avisar de otro | sale el más antiguo del usuario que más tiene |
| Lo que esperaba y lo avisado tenían tope de cuenta, no de bytes (R35) | 256 KiB cada uno |
| Lo que un resumen solo contaba se daba por avisado: un programa real podía no salir nunca | solo lo nombrado cuenta como avisado; el resto sale si se repite |

En la segunda pasada se leyó entero el commit del arreglo (`e13161c`); lo demás no había cambiado.

**Límite que queda** (`PLANS.md`, "Servicio (fase 2)"): mientras otro programa de la misma cuenta
invente miles, uno sin firmar y fuera de Archivos de programa y `System32` puede quedarse sin
explicar (se cuenta) o solo contado en el resumen.

## Tests nuevos o modificados

27 normales y 3 de administrador, nuevos.

- `alerts/tests.rs` (20): un aviso por programa que reintenta mil veces; otra causa; veinte a la vez
  en un resumen; tres por minuto; reinicio; silenciar; entrantes; 10 000 inventados; reparto entre
  usuarios; estado corrupto; topes de cuenta y de bytes; lo no nombrado sale después.
- `desk/tests.rs`: lo silenciado sigue en el historial, marcado.
- `noise/tests.rs`: qué bloqueos son de entrada.
- `protected.rs` y `waiting.rs`: las carpetas protegidas y sus turnos.
- `watch/tests.rs` (2): el instalado se explica entre miles de inventados; reintentar es un aviso y
  una entrada.
- `history/storage.rs`: desinstalar borra `alerts.json`.
- `tests/admin/avisos.rs`: con la WFP real, sesenta intentos dan un aviso, y `alerts.json` se va al
  desinstalar.

Ningún test existente ha cambiado lo que espera.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? Sí: no crea filtros.
- ¿`rewall remove-all` sigue borrándolo todo? Aún no existe (fase 3). `rewall service uninstall`
  borra también `alerts.json`.

## Problemas encontrados

Los tres de la revisión, resueltos con su test antes del arreglo.

## Veredicto

**Se fusiona**, porque todo pasa y los hallazgos están arreglados.
