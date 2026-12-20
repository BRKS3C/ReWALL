# Informe de tests — fix/admin-install-atomic

- **Fecha**: 2026-12-20
- **Rama**: `fix/admin-install-atomic` (prompt 10c)
- **Commit probado**: `0b8de73` (el siguiente, `7161150`, solo cambia `THREAT-MODEL.md`).
  Son los SHA de después de borrar el prompt 10c del historial (antes, `26ff132` y
  `fa168f8`).
- **Qué cambia**: `scripts/claude-admin/install.ps1` crea `C:\ProgramData\ClaudeAdmin` con
  `CreateDirectoryW` y el descriptor de seguridad protegido desde el primer momento, en una
  sola operación atómica. Cierra el hallazgo medio de la revisión con `security-audit` del
  informe `2026-12-20-feat-admin-runner-backup.md`.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | con `scripts\check.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | con `scripts\check.ps1` |
| `cargo test --workspace` | ✅ | 286 pasan, 0 fallan (el cambio no toca Rust) |
| Tests de administrador (`admin/`) | ✅ | `tests\admin\claude-admin-install.ps1` con `Invoke-Admin.ps1`: casos A, B, C y D en verde, 3 de 3 ejecuciones. Antes del arreglo, D fallaba 3 de 3 |
| Dependencias (`security-audit`, `scan-deps.cjs --advisories`) | no aplica | no cambia `Cargo.lock` |
| Revisión de seguridad del cambio (`security-audit`, *diff review*) | ✅ | paquete de 53 KB (diff de `install.ps1`; el test no entra), con `THREAT-MODEL.md`, superficie S5. `gate.cjs` con código 0 y **ningún hallazgo**. Punto de `CLAUDE.md` que tocaba: scripts que se ejecutan como administrador. Propuso actualizar I21 del modelo de amenazas (ver "Seguridad") |
| Sin restos de los tests en WFP | no aplica | no crea objetos WFP |
| Prueba manual | no aplica | no se toca `C:\ProgramData\ClaudeAdmin` ni la tarea: todo con `install.ps1 -InstallDir <carpeta de %TEMP%> -NoTask` |

## Tests nuevos o modificados

- `tests\admin\claude-admin-install.ps1`, **caso D** (nuevo): un vigilante en paralelo (un
  *runspace*) lee en bucle el dueño y la ACL de la carpeta mientras `install.ps1` la crea y la
  prepara, y guarda cada estado distinto en SDDL. Comprueba que la ha visto existir (más de
  3000 lecturas en cada ejecución) y que ningún estado hereda permisos, tiene otro dueño que
  Administradores, da permisos a otra cuenta o deja escribir a Usuarios.
  - Antes del arreglo, 3 de 3 ejecuciones vieron dos estados; el primero, entre `New-Item` y
    `icacls`, era `O:BAD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;<SID del usuario>)`:
    heredado de la carpeta de arriba y con control total para otra cuenta.
  - Con el arreglo, 3 de 3 ejecuciones vieron un solo estado:
    `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`.
- Para analizar esos estados con la misma comprobación que los casos B y C, `Get-AclProblems`
  se partió en `Get-SecurityProblems` (recibe el descriptor) y `Get-AclProblems` (lo lee de la
  ruta). Comprueba lo mismo que antes.

Ningún test existente se ha cambiado: A, B y C esperan lo mismo que antes.

## Seguridad

- No crea, borra ni desactiva objetos WFP, ni toca filtros ajenos.
- **El hallazgo** (medio, CWE-367): otra cuenta sin administrador podía crear
  `C:\ProgramData\ClaudeAdmin` justo entre `Test-Path` y `New-Item`, que da por buena una
  carpeta que ya está. Sería su dueña y podría guardarse un handle con `WRITE_DAC` que ni
  `icacls` ni `Get-Acl` ven, y con él, tras la instalación, darse control total y cambiar
  `runner.ps1`, que la tarea ejecuta elevado. Además, entre `New-Item` y el primer `icacls`
  la carpeta heredaba los permisos de `C:\ProgramData`, donde Usuarios puede crear archivos.
- **El arreglo**: la carpeta se crea con `CreateDirectoryW` (P/Invoke con `Add-Type`) y un
  `SECURITY_ATTRIBUTES` con el descriptor de
  `O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`, convertido con
  `ConvertStringSecurityDescriptorToSecurityDescriptorW` y liberado con `LocalFree`. Si ya hay
  algo con ese nombre (carpeta, archivo o enlace, aunque esté roto), falla con 183 y no se
  instala; con cualquier otro error, tampoco. Se quitan `Test-Path` (ya no hay comprobación
  previa que pueda quedarse vieja) y el primer `icacls` (los permisos vienen con la carpeta).
  Se mantienen la comprobación de carpeta vacía, `icacls /setowner /T` y las comprobaciones
  finales con `Get-Acl`. Los casos A y C se niegan ahora por el 183 de `CreateDirectoryW`.
- **Revisión**: el revisor comprobó que el 183 cubre lo que cubría `Test-Path`, que el SDDL da
  las mismas ACE que daba `icacls` más el dueño desde el principio, el tamaño de
  `SECURITY_ATTRIBUTES` (24 bytes en x64), `LocalFree` en `finally` y que sin token elevado
  falla (1307). Los archivos temporales de `Add-Type` (compila con `csc.exe`) quedan en el
  `%TEMP%` del usuario que instala: otra cuenta (P1) no llega; un programa del propio usuario
  (P2) sí, pero ya controla `-SourceDir` antes de instalar, así que no gana nada nuevo.
- **Modelo de amenazas**: la revisión propuso que I21 diga que lo hace cumplir
  `CreateDirectoryW` y no `Test-Path`. Aplicado en `7161150`, marcado `(assumed)` hasta que lo
  revise el usuario. `plan-units.cjs`: `unmatched_paths` vacío.
- `rewall remove-all` y lo imprescindible (loopback, DHCP, DNS): no aplica, no toca ReWALL.

## Problemas encontrados

Ninguno.

## Veredicto

**Se fusiona**, porque el caso D falló antes del arreglo y pasa después junto con A, B y C (3
de 3 ejecuciones en cada caso), `scripts\check.ps1` está en verde y la revisión con
`security-audit` no deja hallazgos.
