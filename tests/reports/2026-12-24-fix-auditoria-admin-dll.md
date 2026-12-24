# Informe de tests — fix/auditoria-admin-dll

- **Fecha**: 2026-12-24
- **Rama**: `fix/auditoria-admin-dll`
- **Commit probado**: el de la corrección de las reglas de solo herencia (última de la rama).
- **Qué cambia**: arregla `X-543924027b`, `F-a6a5e5ce42`, `F-f90ef1d926` y `F-ee89dbc977` de la auditoría de
  la fase 2.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts\check.ps1` entero |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | también con `admin-tests` |
| `cargo test --workspace` | ✅ | 892 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | 81 pasan; `claude-admin-install.ps1` todo OK. La tanda completa se pasó antes de la corrección de la revisión, que solo toca scripts: después se repitieron `claude-admin-install.ps1` y el comprobador de carpetas (sin elevar, sobre el repositorio real) |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | 1.ª pasada: `gate` 0 y un hallazgo bajo (las reglas de solo herencia no se miraban), arreglado con test. 2.ª: `gate` 0, sin hallazgos. Los scripts de `tests/admin/` no van en el paquete y se leyeron aparte |
| Sin restos de los tests en WFP | ✅ | 0 coincidencias |
| Prueba manual | ✅ | `C:\.cargo` creada por `run-admin-tests.ps1`: dueño Administradores, Usuarios solo lectura |

No probado: el rechazo de una conexión al pipe por la red (faltan los servicios de SMB en este PC).

## Tests nuevos o modificados

- `integration/scripts_admin.rs`: carpetas que el comprobador de cargo y `install.ps1` deben rechazar o
  aceptar, y que el ejecutor no ejecute lo que no puede anotar.
- `rewall-cli/tests/binario.rs`: `rewall.exe` solo importa DLL de System32 y no carga una puesta a su lado.
- `admin/claude-admin-install.ps1`: nueva comprobación de que `audit.log` es solo de SYSTEM y Administradores.

Ningún test existente se ha debilitado.

## Seguridad

No crea, borra ni desactiva objetos de WFP, ni cambia qué tráfico pasa.

## Problemas encontrados

El hallazgo de la revisión, arreglado. Queda fuera del repositorio: el ejecutor **instalado** en
`C:\ProgramData\ClaudeAdmin` no se ha actualizado; lo decide el usuario.

## Veredicto

**Se fusiona.**
