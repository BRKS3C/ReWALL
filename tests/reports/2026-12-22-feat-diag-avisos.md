# Informe de tests — feat/diag-avisos

- **Fecha**: 2026-12-22
- **Rama**: `feat/diag-avisos`
- **Commit probado**: `fc75ae9`
- **Qué cambia**: el diagnóstico dice si hay una regla que permite el programa y que Windows no aplica
  solo por las mayúsculas de su ruta (D14), y los descartes del mismo programa y destino por filtros que
  ya no existen (caso G) salen en un solo bloque, que dice cuántos filtros eran.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | También con `admin-tests` |
| `cargo test --workspace` | ✅ | 509 pasan, 0 fallan (483 antes) |
| Tests de administrador (`admin/`) | ✅ | 25 pasan, 0 fallan, con la tarea `\Claude\AdminRunner`. En `16d7563`: después solo han cambiado tests y documentos |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | No cambia ningún `Cargo.lock` |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | `gate` 0, sin hallazgos. Tocaba: datos de fuera (rutas y nombres de las reglas, eventos) y los topes de la tabla de descartes (I33, I34, I40) |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias del proveedor y la subcapa de los tests; 0 certificados de prueba |
| Comparación con `main` | ✅ | 205 órdenes sobre la copia real del caso amwall (68 programas, en texto, con `--json --details` y con `--to … --udp`, y `status`): iguales byte a byte |

## Tests nuevos o modificados

Nuevos (26):

- `tests/letras.rs` (`rewall-diag`, 12): la regla con `Ñ` se dice con un descarte, sin él y con la ruta de
  `dos_to_nt_path`, en los dos idiomas, y el veredicto es el mismo. No se dice si la diferencia es otra
  (`n`/`ñ`, el signo Kelvin, el Ohm, la `İ`), si la regla es para otro puerto, está apagada o es de otra
  capa, si el programa no está bloqueado ni con una app de la Store sin capacidad.
- `noise/tests.rs` (8): se juntan los filtros que ya no existen; no se juntan dos que siguen existiendo,
  ni otro programa, destino, capa o dirección, ni el ruido, ni las capacidades; la lista de filtros tiene
  tope y cuenta en el de bytes.
- `cli.rs` y `cli_idiomas.rs` (5): `--last` y `--watch`, en texto, en JSON y en los dos idiomas, y que
  `--last` lee los descartes antes que el estado.
- `UtcTime::from_system_time` (1).

Modificados: solo la lista de notas de `idiomas.rs` (dos más) y `FakeSystem`, que apunta en qué orden se
lee WFP. **Los *golden* no han cambiado**, ni lo que espera ningún test anterior.

**Fallos puestos a propósito**: 13, y los tests los detectan todos. Dos se escapaban al principio (no
cobrar la lista de filtros en el tope de bytes y leer el estado antes que los descartes), y por eso hay un
test más y otro reforzado.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No cambia.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica todavía.

## Problemas encontrados

- El paso 9 contaba esa regla como un permiso **para otro programa** y decía «por eso esos sí tienen
  internet (x.exe)», justo del programa que no lo tenía. Arreglado, con su test.
- `why --last` leía el estado de WFP antes que los descartes: un filtro creado entre las dos lecturas
  salía como desaparecido. Ahora es al revés.
- **Queda abierto, ya pasaba antes**: `why --watch` lee el estado como mucho cada 5 s. Si entre medias
  bloquea un filtro nuevo, dice que «ya no existe». Ahora, al menos, no lo junta con otros. El servicio
  no debe heredarlo: está apuntado en el prompt 25.
- `THREAT-MODEL.md`: I33 e I40 cuentan lo nuevo, marcado `(assumed)` hasta que el usuario lo revise.

## Veredicto

**Se fusiona**, porque todo pasa y lo que ya había no cambia.
