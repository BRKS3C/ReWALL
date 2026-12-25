# Informe de tests — fix/auditoria-cli-consola

- **Fecha**: 2026-12-25
- **Rama**: `fix/auditoria-cli-consola`
- **Commit probado**: `43e55d7`
- **Qué cambia**: arregla los 7 hallazgos de la auditoría de la fase 2 sobre `rewall` y lo que escribe en
  la consola (prompt 34i).

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `--features admin-tests` |
| `cargo test --workspace` | ✅ | 947 pasan, 0 fallan |
| Tests de administrador (`admin/`) | no aplica | no cambia WFP, el servicio ni el named pipe: solo `rewall-cli` y `rewall-diag` (texto) |
| Dependencias | no aplica | no cambió `Cargo.lock` |
| Revisión de seguridad del cambio (*diff review*) | ✅ | ver abajo |
| Sin restos de los tests en WFP | no aplica | ningún test toca WFP |
| Prueba manual | no aplica | los tests de integración ejecutan `rewall` entero con un PC falso |

## Hallazgos de la auditoría

| Identificador | Qué pasa ahora |
| --- | --- |
| `F-89d34fceaa` | Una orden sugerida va entre comillas salvo que sea claramente inocua; con `$`, acento grave, `%` o comillas no se ofrece, y se dice |
| `X-6368065c8d` | Los blancos que Unicode no cuenta como espacio son espacios; el titular se parte; una palabra más larga que el ancho se corta |
| `F-91dd023c64` | Una entrada del `PATH` o de "App Paths" que no se puede comprobar se avisa (también en una unidad que no existe o una carpeta que no es Unicode) |
| `X-8b19fbe52f` | Un argumento que no es Unicode se rechaza (`why`, `--last`, `--watch`, `log`) |
| `F-bd244436f8` | `--watch` explica como mucho 3 bloqueos por programa y minuto, y 30 entre todos en texto; el resto, una línea y el total al salir |
| `F-e550f28d6f` | `--watch` relee WFP antes de explicar un filtro que no está en una foto anterior al descarte |
| `X-76bb47abdd` | Ya lo arreglaba el prompt 34e (`identity_since`); aquí solo el test, comprobado quitando el arreglo |

Dos diferencias con el arreglo que proponía la auditoría:

- Las palabras con `\` (rutas) **no** se cortan, para poder copiarlas. Sin espacios, lo que la consola parta de
  ellas no puede parecer una orden.
- En `--json` no hay tope entre todos los programas (lo lee otro programa, y un test de la fase 1 exige
  explicar 250 programas distintos).

## Tests nuevos o modificados

Uno o más por hallazgo en `tests/integration/cli.rs`, `crates/rewall-cli/src/why.rs` y
`crates/rewall-diag/src/tests/salida.rs`. Ningún test existente ha cambiado lo que espera; el PC falso de
`cli.rs` tiene campos nuevos.

## Seguridad

No crea, borra ni toca objetos de WFP. Toca un punto de la lista de `CLAUDE.md`: datos que llegan de fuera
(rutas, `PATH`, eventos, argumentos).

*Diff review* con la *baseline* de la fase 2, en `%LOCALAPPDATA%\security-audit\ReWALL\2026-12-25-fix-auditoria-cli-consola\`.
Las dos primeras lecturas del diff hallaron en los propios arreglos, todo de severidad baja, y quedó arreglado
con su test antes de pasar el `gate`:

- la orden sugerida de una ruta con blancos, cambios de dirección, U+2028, DEL o controles C1 nombraba otro
  archivo;
- un programa copiado en muchas carpetas seguía llenando `--watch`;
- un solo programa podía llenar la espera de releer WFP;
- una unidad que no existe en la consola elevada se callaba.

Última pasada: `gate` 0, sin hallazgos; 2 conocidos: `F-9c4ae94c37` (lo arregla el prompt 34k) y `F-fc1cbe5828` (la auditoría lo dio por
refutado: es intencionado).

## Problemas encontrados

Sin arreglar, fuera de los 7: en la lista de programas ambiguos, las rutas se escriben enteras; una ruta con
muchos espacios podría hacer que la consola pinte su final en la primera columna.

## Veredicto

**Se fusiona.**
