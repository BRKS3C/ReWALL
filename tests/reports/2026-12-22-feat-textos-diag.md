# Informe de tests — feat/textos-diag

- **Fecha**: 2026-12-22
- **Rama**: `feat/textos-diag`
- **Commit probado**: `e090894`
- **Qué cambia**: los textos del diagnóstico salen en español o en inglés (R42, D9) y `Diagnosis`
  pasa a llevar solo datos: notas, motivos y nombres se redactan al enseñarlos. `rewall-sys` lee el
  idioma de la interfaz de Windows. La CLI sigue en español hasta el prompt 19.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | También con `admin-tests` |
| `cargo test --workspace` | ✅ | 459 pasan, 0 fallan (439 antes) |
| Tests de administrador (`admin/`) | ✅ | 24 pasan, 0 fallan, con la tarea `\Claude\AdminRunner`. El cambio no toca WFP, pero sí `rewall-sys` y el lector del JSON de estos tests |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | No cambia ningún `Cargo.lock` |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | `gate` 0, sin hallazgos. Tocaba: `rewall-sys` (con un `unsafe` nuevo, en `lang.rs`), datos de fuera que se enseñan (I34) y la memoria de la caché (I38). Vistos otra vez tres hallazgos de la auditoría de la fase 1, que este cambio no toca: `F-800df6d5d7`, `F-9beba56650` y `F-bce9c59602` |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias del proveedor y la subcapa de los tests; 0 certificados de prueba |
| Prueba manual | ✅ | El `rewall` de `main` y el nuevo, con la copia real del caso amwall: `status` y `why` de sus 68 programas y 3 más, con `--details`, `--json` y `--to … --udp --json`. 215 órdenes, todas iguales byte a byte. El inglés, leído entero con `--details` en cuatro casos |

## Tests nuevos o modificados

Nuevos:

- Golden en inglés del caso amwall (`java-evento.en.txt`, `java-estatico.en.txt` y
  `curl-estatico.en.txt`), escritos a mano a partir de los españoles y subidos antes que el código.
  Pasaron a la primera. Los españoles no han cambiado.
- `tests::idiomas` (`rewall-diag`): cada nota, etiqueta y nombre de la tabla, en los dos idiomas; los
  datos no llevan frases; los errores y el nombre del Firewall de Windows salen en el idioma que se
  pide. Su `check_both_languages` se ejecuta además con cada diagnóstico de los demás tests.
- `lang` (`rewall-model` y `rewall-sys`): español solo si es el primer idioma preferido, de cualquier
  región; sin una traducción, no compila (*doctest* `compile_fail`).
- `probe_error` (`rewall-model`): cada motivo, en los dos idiomas, y los números de error de Windows.

Modificados, **por el cambio de tipos que pide el prompt 18; lo que esperan es lo mismo**:

- Los que buscaban una frase en una nota o en un motivo (`contains`) la buscan en su texto en
  español. Los que comparaban un `String` comparan el dato equivalente.
- Los que leían el JSON de la CLI como `Diagnosis` o `StatusReport` (6 de integración y 4 de
  administrador) usan `integration/cli_json.rs`. Ese JSON lleva textos y `Diagnosis`, datos, así que
  ya no se puede leer directamente. El lector exige que notas, nombres y motivos sean texto y que
  todo lo demás siga siendo, campo a campo, un `Diagnosis`. Las comprobaciones no han cambiado.
- Los de ida y vuelta por JSON (`rewall-diag`) usan el JSON que irá por el pipe, el de `serde`.
- **Uno cambia una letra de lo que espera**: `probe::tests::trait_object` esperaba «el servicio
  secreto» y ahora «el servicio «secreto»». El texto sin comillas lo inventaba la sonda falsa del
  test; el de verdad (`rewall-sys`) siempre las ha llevado, y ahora sale de un solo sitio.
  **Pendiente de que el usuario lo dé por bueno.**

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No cambia.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica todavía.

## Problemas encontrados

- Los motivos de `rewall-sys` («acceso denegado», «pasa por un enlace»…) también acababan escritos en
  español dentro de `Diagnosis`. El prompt solo citaba las notas y los motivos de `rewall-diag`; se
  han pasado todos a datos, porque el servicio los enviará por el pipe.
- `THREAT-MODEL.md`: `ProbeError` cambia de archivo (G2) y se añade `ui_lang` (S2), marcado
  `(assumed)` hasta que el usuario lo revise.

## Veredicto

**Se fusiona**, porque todo pasa y la salida en español es idéntica.
