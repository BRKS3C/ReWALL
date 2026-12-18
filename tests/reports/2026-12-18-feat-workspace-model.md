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
