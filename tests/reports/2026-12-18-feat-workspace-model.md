# Informe de tests — feat/workspace-model

- **Fecha**: 2026-12-18
- **Rama**: `feat/workspace-model`
- **Commit probado**: `54f0e78` (era `c893f77`: el SHA cambió al borrar el prompt 04 del
  historial; el contenido probado es el mismo)
- **Qué cambia**: crea el workspace de Cargo de la fase 1 (crates vacíos salvo el modelo), el
  crate `rewall-model` completo y `scripts/check.ps1` (prompt 04).

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | con `scripts/check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | sin avisos |
| `cargo test --workspace` | ✅ | 37 pasan (36 unitarios de `rewall-model` y 1 de integración), 0 fallan |
| Tests de administrador (`admin/`) | no aplica | no toca WFP, el servicio ni el named pipe; el primero llega en el prompt 11 |
| Sin restos de los tests en WFP | no aplica | ningún test crea objetos WFP |
| Prueba manual | ✅ | `cargo build --release` compila `rewall.exe` (112 KB), que imprime `rewall 0.1.0`. `scripts/check.ps1` con un fallo de formato provocado para en `fmt` y devuelve 1 |
| `cargo audit` | ✅ | Hecho después de fusionar (fusión el 2026-12-18; comprobación el 2026-12-19, prompt 04a). Sin avisos: 0 vulnerabilidades y 0 avisos (*unmaintained*, *unsound*, *yanked*) en los 19 paquetes de `Cargo.lock` (13 externos, entre ellos `serde` 1.0.230, `serde_json` 1.0.157 y `thiserror` 2.0.21, y los 6 del workspace). cargo-audit 0.23.0; base de RustSec con 1662 avisos (commit `5d94d31`, 2026-12-18). `windows` no está en `Cargo.lock` porque nadie la usa todavía, así que aún no se ha auditado |
| Revisión de seguridad del cambio | ✅ | Hecha después de fusionar (2026-12-19, prompt 04a). Sin hallazgos en `crates/rewall-model`; detalle en "Revisión de seguridad del cambio", abajo |

### Revisión de seguridad del cambio (2026-12-19, después de fusionar)

Hecha a mano con la lista de `CLAUDE.md` ("Revisión de seguridad de cada cambio"):
`/security-review` revisa el diff pendiente de la rama, y la rama ya estaba fusionada.

- **Sin `unsafe` ni E/S**: `lib.rs` lleva `#![forbid(unsafe_code)]`. De `std` solo usa los
  tipos de dirección IP y `Path` (en la firma del *trait* `SystemProbe`, que no se implementa
  en este crate).
- **Sin pánicos fuera de los tests**: ningún `unwrap`, `expect`, `panic!` ni índice sin
  comprobar en el código de producción.
- **`Guid::from_str`**: quita la llave final solo si hay llave de apertura y el texto acaba en
  `}`, así que corta en un límite de carácter; rechaza lo que no es ASCII antes de contar los
  36 caracteres. **`Key::parse`** nunca falla (lo desconocido va a `Key::Unknown`). Con serde,
  `Guid` devuelve `Err` y `Key` no falla; `WfpSnapshot` reconstruye sus índices sin indexar a
  ciegas (las búsquedas usan `get`). `UtcTime`, `utf16le_to_string`, `MatchType::from_raw` y
  `Flags` tampoco pueden hacer pánico.
- **Comprobado con una prueba desechable** (fuera del repositorio, compilada en debug para que
  también salten los desbordamientos aritméticos): 300 000 textos aleatorios y GUID mutados
  por `Guid::from_str`, `Key::parse`, su serde, `Flags`, `MatchType` y `ActionType`; 300 000
  números por `UtcTime` (incluido `u64::MAX`), los `from_raw` y la ida y vuelta de `Guid`;
  300 000 *blobs* por `utf16le_to_string`; 300 000 JSON de una foto con mutaciones por
  `WfpSnapshot` (56 806 se leen y se recorren), y textos de 10 MB. **0 pánicos.**
- **Observaciones para fases siguientes** (no son fallos):
  - `ConditionValue::Range` es recursivo. serde_json corta a 128 niveles de anidación (unos
    64 `Range`) con un `Err`, comprobado con 100 000 niveles. Si el named pipe usa otro
    formato, hay que comprobar que también tiene límite: un desbordamiento de pila aborta el
    proceso.
  - `GuidParseError` guarda el texto entero que falló: con una entrada enorme, el mensaje es
    igual de grande. Conviene recortarlo cuando el lector de netsh o el servicio lo registren.
  - Los índices de `WfpSnapshot` usan el `HashMap` estándar (SipHash con semilla aleatoria):
    las claves que llegan de fuera no pueden provocar colisiones a propósito.

## Tests nuevos o modificados

- `guid::tests`: formato como netsh, ida y vuelta, mayúsculas y sin llaves, errores (longitud,
  guiones, no hexadecimal, llaves sin cerrar, no ASCII), campos de la estructura `GUID` y serde.
- `key::tests`: tablas de `fwpmu.h` ordenadas y coherentes en los dos sentidos, nombres que
  escribe netsh, `Key::parse` (nombre conocido, GUID, desconocido) y serde.
- `layer::tests`: 28 capas sin GUID repetidos, GUID → nombre y nombre → GUID contra valores
  copiados a mano de `fwpmu.h`, `*_DISCARD` y v4/v6.
- `flags::tests`: texto de flags como el prototipo y nombres desconocidos (`HAS_FILTER_ORIGIN`).
- `action::tests`: valores y nombres de `FWP_ACTION_*`, desconocidos y callouts.
- `object::tests`: las cuatro filas de la tabla de fuerza de la acción (permitir blando,
  permitir duro, bloqueo duro siempre, callout) como método de `Filter`, flags y rango de peso.
- `condition::tests`: `FWP_MATCH_*`, *blob* de `appId` en UTF-16LE y serde de los valores.
- `event::tests`: fechas `FILETIME` conocidas, direcciones y serde de un `NetEvent`.
- `snapshot::tests`: `effective_provider` sin proveedor en el filtro (caso amwall), con
  proveedor propio y sin subcapa; índices; serde que reconstruye los índices.
- `probe::tests`: el *trait* `SystemProbe` como objeto con una sonda falsa.
- `integration::model_guid_and_layer_table`: GUID del proveedor de ReWALL y tabla de capas
  desde fuera del crate.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No aplica: no hay reglas.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica: todavía no existe.

## Problemas encontrados

- Cargo avisaba de dependencias del workspace sin usar: los crates propios se añaden cuando
  alguien los usa y `windows` se permite con `[workspace.lints.cargo]` (receta en `SKILLS.md`).

## Veredicto

**Se fusiona**, porque todas las comprobaciones pasan y el cambio no toca WFP.
