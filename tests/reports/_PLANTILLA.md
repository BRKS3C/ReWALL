# Informe de tests — <rama>

Copia este archivo como `tests/reports/AAAA-MM-DD-<rama>.md` y rellénalo antes de fusionar con
`main`. Si alguna comprobación falla, la rama **no se fusiona** (ver "Regla de oro" en
`CLAUDE.md`).

- **Fecha**: AAAA-MM-DD
- **Rama**: `feat/…` / `fix/…` / `refactor/…`
- **Commit probado**: `<hash corto>`
- **Qué cambia**: una o dos frases.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ / ❌ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ / ❌ | |
| `cargo test --workspace` | ✅ / ❌ | N pasan, N fallan |
| Tests de administrador (`admin/`) | ✅ / ❌ / no aplica | N pasan, N fallan. Motivo si no aplica |
| Sin restos de los tests en WFP | ✅ / ❌ / no aplica | coincidencias del GUID del proveedor de los tests en `netsh wfp show filters` (debe ser 0) |
| Prueba manual | ✅ / ❌ / no aplica | qué se probó y cómo |

## Tests nuevos o modificados

- `nombre_del_test`: qué comprueba.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? Si es así, ¿solo los de ReWALL, con sus GUID fijos?
- ¿Toca filtros ajenos? Si es así, ¿pide confirmación y guarda antes la copia de WFP?
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)?
- ¿`rewall remove-all` sigue borrándolo todo?

## Problemas encontrados

Ninguno / descripción, y cómo se resolvieron.

## Veredicto

**Se fusiona** / **No se fusiona**, porque …
