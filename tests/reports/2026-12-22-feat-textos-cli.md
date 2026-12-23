# Informe de tests — feat/textos-cli

- **Fecha**: 2026-12-22
- **Rama**: `feat/textos-cli`
- **Commit probado**: `7e0d573`
- **Qué cambia**: `status`, la ayuda, los errores de uso y los de lectura (WFP y copia de netsh) salen
  en español o en inglés, según Windows (R42, D9). Con esto, todo lo que imprime `rewall` está en los
  dos idiomas.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | También con `admin-tests` |
| `cargo test --workspace` | ✅ | 483 pasan, 0 fallan (459 antes) |
| Tests de administrador (`admin/`) | ✅ | 25 pasan, 0 fallan (24 antes), con la tarea `\Claude\AdminRunner` |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | No cambia ningún `Cargo.lock` |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | `gate` 0, sin hallazgos. Tocaba: `rewall-sys` (`wfp/mod.rs`, sin `unsafe` nuevo), el lector del XML de netsh (I5) y los textos de fuera que van a la consola (I34) |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias del proveedor y la subcapa de los tests; 0 certificados de prueba |
| Prueba manual | ✅ | El `rewall` de `main` y el nuevo, en español, con la copia real del caso amwall: 325 órdenes (68 programas de la copia y 7 más, con `--details`, `--json` y `--to … --udp`, y los errores de uso), iguales byte a byte y con el mismo código de salida. En vivo, como administrador y en los dos idiomas: `status`, `why --last`, `why --last --details` y `why curl --details`. El inglés, leído entero, también la ayuda y los errores |

## Tests nuevos o modificados

Nuevos:

- Golden en inglés de la CLI (`status.en.txt`, `why-java.en.txt` y `why-curl.en.txt`), escritos a mano a
  partir de los españoles, antes que el código. Pasaron a la primera. Los españoles no han cambiado.
- `cli_idiomas` (integración): cada código de salida, los 16 errores de uso, `--last`, `--watch`, las
  notas y la recogida de eventos, en los dos idiomas y sin mezclarlos; la ayuda tiene las mismas
  órdenes, opciones y códigos en los dos.
- `textos` (integración): recorre los textos **en el código fuente**. Falla si el inglés es igual que el
  español (única excepción: «antivirus»), si lleva algo en español, si los dos no llevan los mismos
  valores o si queda un texto en español sin pareja. Comprobado con cuatro fallos puestos a propósito:
  los detecta todos.
- `binario.rs` (`rewall-cli`): `rewall.exe` sale en el idioma que da Windows, sea cual sea.
- `en_vivo_tambien_sale_en_ingles` (administrador): las tres órdenes sobre la WFP real.
- `wfp_reason`, `Lang::join` y los errores de `rewall-netsh`: en los dos idiomas.

Modificados, **por el cambio de tipos que pide el prompt 19; lo que esperan es lo mismo**:

- Los errores de uso y los de `rewall-netsh` ya no guardan frases: donde se miraba el `String`
  (`context`, `UsageError`), se mira su texto en español, con la misma frase esperada. Los que creaban
  un `NetshError` a mano lo crean con los datos equivalentes.
- `render_status_text` y `render_status_json` reciben el idioma, y los sistemas falsos dan el suyo.
- Los de administrador fijan el español; el de `why --watch` espera el idioma que da Windows (R41).

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No cambia.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica todavía.

## Problemas encontrados

- Los errores de un XML mal formado salían en inglés también en español: eran los de `roxmltree`. Ahora
  se redactan en los dos idiomas, con la línea y la columna.
- `--state ""` daba un error interno de Rust en inglés (código 1). Ahora es un error de uso, como
  `--state=` (código 2).
- Se han corregido varias concordancias del español cuando hay uno solo («1 descarte que importan»,
  «1 dueño no se comprobaron»…). Ningún golden las tenía.
- `lang::tests::este_pc_tiene_windows_en_espanol` (`rewall-sys`, prompt 18) solo pasa en un Windows en
  español. No lanza `rewall.exe` y no se ha tocado; **para cambiarlo hace falta el visto bueno del
  usuario**.
- `THREAT-MODEL.md`: I5 cita ahora `XmlError` y S4 dice de dónde sale el idioma, marcado `(assumed)`
  hasta que el usuario lo revise.

## Veredicto

**Se fusiona**, porque todo pasa y la salida en español es idéntica.
