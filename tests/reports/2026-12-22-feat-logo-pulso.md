# Informe de tests — feat/logo-pulso

- **Fecha**: 2026-12-22
- **Rama**: `feat/logo-pulso`
- **Commit probado**: `9cd13e3`
- **Qué cambia**: el logo pasa a ser el que eligió el usuario (escudo con un pulso) y los estados de
  la bandeja se rehacen a juego (`assets/logo/`). El código de ReWALL no cambia.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | También con `admin-tests` |
| `cargo test --workspace` | ✅ | 439 pasan, 0 fallan |
| `scripts/logo`: fmt, clippy y `--check` | ✅ | |
| Tests de administrador (`admin/`) | no aplica | No toca WFP, el servicio ni el pipe |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | No cambia ningún `Cargo.lock` |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | no aplica | Solo imágenes y documentación |
| Sin restos de los tests en WFP | no aplica | |
| Prueba manual | ✅ | La lámina que mandó el usuario, dibujada otra vez con estos SVG: 0 píxeles distintos de 1240 x 760. Los cuatro `.ico`, cargados por Windows (`System.Drawing.Icon`) a 16, 20, 24, 32 y 40 px, en claro y oscuro |

## Tests nuevos o modificados

Ningún test existente se ha cambiado: los dos de `logo.rs` pasan con los iconos nuevos.

## Seguridad

No toca WFP, filtros ajenos ni el código del programa.

## Problemas encontrados

Con el disco de estado arriba a la derecha, como en el logo anterior, se perdían la punta del escudo
y la mitad del pulso. Va abajo a la derecha.

## Veredicto

**Se fusiona**, porque todo pasa y es el logo que pidió el usuario.
