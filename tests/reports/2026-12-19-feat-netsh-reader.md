# Informe de tests — feat/netsh-reader

- **Fecha**: 2026-12-19
- **Rama**: `feat/netsh-reader`
- **Commit probado**: `64985aa` (era `063ec73`: el SHA cambió al borrar el prompt 06 del
  historial; el contenido probado es el mismo)
- **Qué cambia**: implementa `rewall-netsh` (prompt 06): lee una copia de
  `netsh wfp show state` (UTF-8 con o sin BOM, con la basura del final) y la convierte en un
  `WfpSnapshot` del modelo, con proveedores, subcapas, capas y filtros completos. Añade
  `roxmltree` 0.21.3 y el ejemplo `read_state` para medir.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | con `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | sin avisos (tras cambiar un `chunks_exact(2)` por `as_chunks::<2>()`) |
| `cargo test --workspace` | ✅ | 82 pasan, 0 fallan: 36 de `rewall-model`, 35 de `rewall-netsh` y 11 de integración (10 nuevos) |
| Tests de administrador (`admin/`) | no aplica | no toca WFP, el servicio ni el named pipe: solo lee un archivo |
| `cargo audit` | ✅ | `Cargo.lock` cambia (`roxmltree` 0.21.3, que trae `memchr`): 0 vulnerabilidades y 0 avisos en 20 paquetes, base de 1662 avisos; `--deny warnings` devuelve 0 |
| Revisión de seguridad del cambio | ✅ | `/security-review` sobre `main...feat/netsh-reader`, con la lista de `CLAUDE.md` (datos de fuera: XML de netsh). Ningún hallazgo con confianza ≥ 8 y ningún pánico alcanzable; dos mejoras menores aplicadas. Detalle abajo |
| Sin restos de los tests en WFP | no aplica | ningún test crea objetos WFP |
| Prueba manual | ✅ | el ejemplo `read_state` sobre la copia original **sin anonimizar** (`%LOCALAPPDATA%\wfp-backup-2026-12-18\state.xml`: BOM, basura tras la raíz y las secciones que el fixture no tiene) da los mismos recuentos que el fixture: 15 proveedores, 21 subcapas, 99 capas, 1094 filtros y 2852 condiciones |

## Tiempo de lectura del fixture

`cargo run -p rewall-netsh [--release] --example read_state -- tests\fixtures\wfp\2026-12-18-amwall\state.xml N`,
Ryzen 5 5600, con el archivo ya en la caché del sistema. Fixture de 2 896 741 bytes con 1094
filtros y 2852 condiciones:

| Perfil | `read_state_file` (abrir, leer y convertir) | `parse_state` (desde memoria) | Solo el árbol de `roxmltree` |
| --- | --- | --- | --- |
| release (50 veces) | mediana **26,0 ms** (mín 25,7, máx 27,4) | 25,3 ms | 21,3 ms |
| debug (20 veces) | mediana **216,7 ms** (mín 213,6, máx 217,9) | 215,9 ms | 169,3 ms |

Unos cuatro quintos del tiempo son de `roxmltree`; la conversión al modelo añade unos 4 ms en
release. La copia original (3 010 185 bytes) tarda lo mismo: 27,0 ms en release y 222 ms en
debug.

## Tests nuevos o modificados

Unitarios de `rewall-netsh` (35), con XML pequeños escritos en el test:

- `trim::tests`: recorte de la basura real (`<firewallState>` con CRLF), BOM, basura que no es
  UTF-8 (se recorta antes de validar), raíz vacía, atributos con `/>` entre comillas,
  declaración y comentarios, el último cierre gana y `</wfpstateOtro>` no cuenta; errores (sin
  raíz, DTD, raíz sin cerrar, UTF-16).
- `value::tests`: cada tipo de valor de condición: vacío, enteros sin y con signo, reales,
  `FWP_UINT32` escrito como IPv4, *blob* del `ALE_APP_ID` (ruta NT), *blob* vacío y con
  espacios, `BYTE_ARRAY16` como IPv6 y en hexadecimal, `BYTE_ARRAY6`, SID, descriptor de
  seguridad (SDDL), cadena, máscaras v4 y v6, rangos de puertos, de IPv4 y de IPv6, rango
  anidado y tipos o valores que no se entienden (quedan en `Unknown` sin fallar).
- `tests` (en `lib.rs`): todas las secciones, un filtro completo (el catch-all de amwall),
  `effective_provider` con un filtro **sin** `providerKey`, BOM y basura, nombres desconocidos
  (flags, capa, acción, campo, comparación, tipo) y bits en hexadecimal (`00008000`),
  condiciones, pesos (`Auto`, `Range`, `Exact`, `Unknown`) y la clave del callout, errores con
  el elemento y la línea (`filterId` ausente, `effectiveWeight` no numérico, peso de 300, peso
  de subcapa de 70000, `layerId` ausente, condición sin valor), raíces que no son
  `wfpstate`, DTD, UTF-8 inválido, límite de tamaño, error de E/S con la ruta y GUID en
  mayúsculas; `huge_names_are_shortened_in_errors`: un nombre de raíz o una clave de 10 000
  caracteres sale recortado en el error (falla sin el arreglo de la revisión de seguridad).
- `error::tests`, `node::tests` y `reader::tests`: recorte de valores largos en los mensajes,
  números (decimal, `0x`, desbordamientos), líneas y flags en hexadecimal.

De integración (`tests/integration/netsh_amwall.rs`, 10), sobre el fixture:

- `counts_of_the_whole_state`: 15 proveedores, 21 subcapas, 99 capas y 1094 filtros; índices
  completos; la capa 48 es `ALE_AUTH_CONNECT_V4`.
- `amwall_filters_by_layer`: 472 de amwall: 245, 75, 68 y 68 en las capas ALE y 16 en otras
  (`IPFORWARD`, `*_ICMP_ERROR`, `INBOUND_TRANSPORT_*_DISCARD`); 16 de arranque (12 en esas
  otras capas y 4 en `ALE_AUTH_RECV_ACCEPT`).
- `catch_all_90255_is_a_hard_block`: nombre, `FWP_ACTION_BLOCK`, flags
  `PERSISTENT|CLEAR_ACTION_RIGHT` (y ninguna desconocida), peso pedido de rango 8, peso
  efectivo `0x8000000000000000`, bloqueo duro, capa, subcapa y proveedor; y los catch-all
  90256–90258 en las otras tres capas ALE.
- `amwall_sublayer_outweighs_microsoft`: la subcapa de amwall pesa `0xFFFE`; las otras 20 (de
  Microsoft) no pasan de `0xC000` (`RPC_AUDIT` pesa justo eso).
- `amwall_provider_has_no_service`: sin `serviceName`, descripción "Rust port of simplewall…",
  `PERSISTENT`; el del Firewall de Windows sí dice `mpssvc`.
- `effective_provider_resolves_filters_without_provider_key`: los filtros sin `providerKey`
  (ninguno en esta copia) responden al proveedor de su subcapa; los de la subcapa de amwall
  llevan el suyo.
- `there_are_filters_in_discard_layers`: hay filtros en capas `*_DISCARD`, entre ellos los dos
  "stealth" de amwall (90328 y 90329), con su callout `SILENT_DROP`.
- `allow_curl_has_its_nt_path`: 8 "Allow curl.exe" con una condición `ALE_APP_ID` igual a la
  ruta NT (90173, `system32`; 90197, Git); ningún "Allow java.exe".
- `every_condition_value_is_understood`: ninguno de los 2852 valores queda en `Unknown`, con
  el recuento de cada uno de los 11 tipos.
- `unknown_flags_of_windows_11_are_kept`: 186 filtros con `FWPM_FILTER_FLAG_HAS_FILTER_ORIGIN`,
  guardada por su nombre.

Se adapta el programa a los tests, no los tests al programa: **ningún test existente se ha
cambiado** y el fixture no se ha tocado. Los datos esperados salen del prompt 06,
`tests/fixtures/README.md` y `SKILLS.md`. Dos frases del prompt no cuadraban con los datos y se
investigaron (ver "Problemas encontrados"); los tests comprueban lo que dicen el fixture y su
README, que se verificaron en el prompt 05 con un script independiente.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No. Solo lee un archivo.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No aplica.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica.
- **Datos de fuera** (el XML puede venir de otra máquina): `roxmltree` con `allow_dtd: false` y
  el recorte rechaza también `<!DOCTYPE`, así que no hay entidades ni XXE; nada del XML se usa
  para construir rutas ni comandos; límite de 256 MiB (`MAX_STATE_BYTES`) comprobado antes de
  leer y con `take` al leer; sin `unwrap`, `expect` ni `unsafe` fuera de los tests
  (`#![forbid(unsafe_code)]`); los índices de `trim.rs` están acotados; los valores que salen
  en un error se recortan a 64 caracteres.

### Revisión de seguridad del cambio

Hecha con `/security-review` sobre `main...feat/netsh-reader`: un análisis del diff y de cómo
fluye el XML hasta el modelo. Se descarta todo lo que no llega a confianza 8 de 10. Resultado:
**ningún hallazgo de seguridad**. Qué se miró:

- **XXE y entidades**: imposible. `allow_dtd: false` hace que `roxmltree` rechace cualquier
  `<!DOCTYPE` antes de leerlo, no hay `entity_resolver` y el recorte rechaza también la DTD.
  Solo se expanden las 5 entidades predefinidas y las referencias numéricas.
- **Rutas o comandos construidos con el XML**: ninguno. El único acceso a disco es abrir la
  ruta que pasa quien llama; no se lanza nada ni se registra nada.
- **Pánicos con datos malformados**: ninguno. Se revisaron a mano los índices de `trim.rs`,
  `node.rs`, `value.rs` y `lib.rs`, y las funciones del modelo que ahora reciben texto de
  fuera (`Key::parse`, `Flags::from_names`, `ActionType::from_name`…). Además, un arnés de
  *fuzzing* desechable (fuera del repositorio, ya borrado) pasó 400 000 mutaciones de un XML
  con todas las secciones, 1 500 del fixture real y 24 casos a mano: 0 pánicos.
- **Datos personales en los mensajes de error**: los valores solo salen en errores de campos
  numéricos, recortados a 64 caracteres; los de las condiciones (rutas, SID) nunca acaban en
  un error. **Mejora aplicada**: el contexto de subcapas y capas y los nombres de raíz de
  `WrongRoot` y `UnclosedRoot` no se recortaban; ahora sí (commit `64985aa`, con test).
- **Mejora aplicada**: el comentario del ejemplo `read_state` decía que nunca escribe rutas,
  pero un error puede citar la ruta pasada o una clave: corregido.
- **Para las fases siguientes** (anotado en `SKILLS.md`): una copia de netsh se puede
  falsificar, así que nunca debe servir para decidir qué es de ReWALL ni para borrar o
  desactivar un filtro; eso se decide releyendo la WFP real. Y el modelo lleva rutas y SID:
  lo que se registre a partir de él sigue la regla de anonimizar.
- `cargo audit`: ver la tabla.

## Problemas encontrados

- **El prompt decía "los demás, 16, son de arranque"**, y no es así: de los 472 filtros de
  amwall, 16 están fuera de las cuatro capas ALE y 16 son de arranque, pero no son los mismos
  (12 de arranque en las otras capas y 4 en `ALE_AUTH_RECV_ACCEPT`; 4 de las otras capas no
  son de arranque: los dos *stealth* de `*_DISCARD` y dos en `OUTBOUND_ICMP_ERROR`).
  `tests/fixtures/README.md` ya lo decía bien; `SKILLS.md` lo dejaba ambiguo y se ha
  corregido. El test comprueba los dos datos por separado.
- **Filtros sin `providerKey` en el caso amwall**: la especificación y dos comentarios de
  `rewall-model` decían que los filtros de amwall no tenían `providerKey`. En las dos copias
  del 2026-12-18 (`show state` con 1094 filtros y `show filters` con 1054) **ninguno** está sin
  él. Corregidos los comentarios, y anotado en la especificación y en `SKILLS.md`. El caso
  sigue cubierto por los tests unitarios (requisito R05).
- `netsh` escribe los `FWP_UINT32` de direcciones como IPv4 con puntos y los
  `FWP_BYTE_ARRAY16_TYPE` como IPv6; en las acciones de callout, la clave va en `<filterType>`;
  y en las flags de los callouts aparece un `00000020` en hexadecimal. Todo anotado en
  `SKILLS.md`, "Leer una copia de `netsh wfp show state`".
- Clippy avisó de "using `chunks_exact` with a constant chunk size": resuelto con
  `as_chunks::<2>()`, como ya hace `rewall-model`.

## Veredicto

**Se fusiona**: pasan `scripts/check.ps1` (82 tests), los tests del punto 5 del prompt 06 y `cargo audit`, y la revisión de seguridad no encontró nada (sus dos mejoras menores están aplicadas y probadas).
