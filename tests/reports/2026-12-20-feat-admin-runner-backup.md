# Informe de tests — feat/admin-runner-backup

- **Fecha**: 2026-12-20
- **Rama**: `feat/admin-runner-backup`
- **Commit probado**: `59a19ab`
- **Qué cambia**: copia en `scripts/claude-admin/` del ejecutor de administrador
  (`C:\ProgramData\ClaudeAdmin`) para reinstalar la tarea `\Claude\AdminRunner` tras formatear,
  con `install.ps1` corregido (hallazgo de seguridad) y su test de administrador. Sin código
  Rust.

## Comprobaciones

| Comprobación | Resultado | Notas |
| --- | --- | --- |
| `cargo fmt --all -- --check` | ✅ | `scripts\check.ps1` en `45cf7bf`; los commits siguientes solo tocan documentación y comentarios de `.ps1` |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ | ídem |
| `cargo test --workspace` | ✅ | 216 pasan, 0 fallan |
| Tests de administrador (`admin/`) | ✅ | `tests/admin/claude-admin-install.ps1` (nuevo), lanzado con `Invoke-Admin.ps1`: 23 comprobaciones OK, 0 FALLA, en `45cf7bf` y de nuevo en `59a19ab`. Antes del arreglo (`df78627`) fallaban 6 (casos A y C). Los tests de administrador de Rust aún no existen |
| `cargo audit` | no aplica | `Cargo.lock` no cambia |
| Revisión de seguridad del cambio | ✅ | `/security-review` del diff de la rama y la lista de `CLAUDE.md` (scripts que se ejecutan como administrador). La primera (2026-12-19, en la sesión que creó la rama) encontró el hallazgo de abajo; la nueva, tras el arreglo, no deja hallazgos (uno por debajo del umbral, ver "Problemas encontrados") |
| Sin restos de los tests en WFP | no aplica | no toca WFP. El test borra su carpeta de `%TEMP%` y lo comprueba ("sin restos en %TEMP%") |
| Prueba manual | ✅ | `runner.ps1`, `Invoke-Admin.ps1` y `README.md` de la copia, idénticos byte a byte (`Get-FileHash`) a los instalados en `C:\ProgramData\ClaudeAdmin`; `install.ps1`, distinto a propósito: es el corregido. Ni la carpeta instalada ni la tarea se han tocado |

## Tests nuevos o modificados

- `tests/admin/claude-admin-install.ps1` (PowerShell, solo ASCII, necesita administrador):
  ejecuta `install.ps1 -InstallDir <carpeta de %TEMP%> -NoTask` y borra todo al acabar.
  - **Caso A**: la carpeta ya existe con `Todos:(OI)(CI)F`. `install.ps1` tiene que negarse:
    código distinto de 0, ninguna línea `INSTALADO` en el log y ningún `runner.ps1` copiado.
  - **Caso B**: carpeta nueva. Código 0 y `INSTALADO`; la carpeta no hereda permisos, no es un
    enlace y su dueño es Administradores; en ella y en cada archivo solo hay SYSTEM y
    Administradores con control total y Usuarios sin escritura; solo los cinco archivos
    esperados; los tres copiados, idénticos a los del repositorio.
  - **Caso C**: un junction en lugar de la carpeta. Tiene que negarse y no escribir nada en
    el destino del enlace.

Ningún test existente se ha cambiado.

## Seguridad

- ¿Crea, borra o desactiva objetos WFP? No.
- ¿Toca filtros ajenos? No.
- ¿Sigue pasando lo imprescindible (loopback, DHCP, DNS)? No aplica: no toca la red.
- ¿`rewall remove-all` sigue borrándolo todo? No aplica.

**Hallazgo (revisión del 2026-12-19, confianza 7/10, por debajo del umbral 8 del skill pero
real)**: `install.ps1` reutilizaba `C:\ProgramData\ClaudeAdmin` si ya existía. En
`C:\ProgramData` cualquier cuenta puede crear esa carpeta antes y darse un permiso explícito
(`Todos:(OI)(CI)F`) que `icacls /inheritance:r /grant:r` no quita, y `Copy-Item -Force`
conservaba los permisos de un `runner.ps1` previo: otra cuenta sin administrador podría
cambiar `runner.ps1` y conseguir administrador a través de la tarea.

- **Test que lo reproduce**: `tests/admin/claude-admin-install.ps1`, casos A y C. Con el
  `install.ps1` anterior instalaba y salía con 0 (6 FALLA). Commit `df78627`.
- **Arreglo** (`45cf7bf`): si la carpeta ya existe (o es un enlace), error con el aviso de
  desinstalar antes; se crea con `New-Item` sin `-Force` y con `-ErrorAction Stop`; los
  permisos se ponen antes de copiar nada y se comprueba que la carpeta sigue vacía; después,
  `icacls /setowner '*S-1-5-32-544' /T`; se comprueba `$LASTEXITCODE` de cada `icacls`; antes
  de registrar la tarea y escribir `INSTALADO`, `Get-Acl` de la carpeta y de cada archivo
  (sin herencia, dueño Administradores, solo SYSTEM, Administradores y Usuarios sin
  escritura, sin enlaces y solo los archivos esperados); `exit 1` si falla y `exit 0` si
  instala.
- **Nueva revisión** (`/security-review` del diff completo de la rama): sin hallazgos. Comprobó
  además, sin administrador, una carpeta pendiente de borrado (`New-Item` falla), un ACE
  condicional de `Todos` (lo detecta la comprobación final) y el truco de convertir la carpeta
  vacía en un junction con un handle abierto (lo detecta el atributo de enlace).

## Problemas encontrados

- El hallazgo de arriba, resuelto.
- **Por debajo del umbral (confianza 0,5), no aplicado**: la comprobación de carpeta nueva no
  es atómica. `New-Item` comprueba si existe y llama a `Directory.CreateDirectory`, que da por
  buena una carpeta que ya esté. Si otra cuenta la crea justo entre `Test-Path` y `New-Item`
  (microsegundos), sería su dueña y podría dejar abierto un handle con escritura sobre
  `runner.ps1` antes de limpiar los permisos; la comprobación final lee permisos, no handles.
  La revisión no encontró forma de acertar ese momento. Se corrigió el comentario de
  `install.ps1` que decía lo contrario (`59a19ab`). Endurecimiento posible, si el usuario lo
  quiere: crear la carpeta con `CreateDirectoryW` por P/Invoke y un descriptor de seguridad
  protegido (falla de forma atómica si existe y quita la ventana con permisos heredados).

## Veredicto

**Se fusiona**, porque el test que reproducía el fallo pasa tras el arreglo, la nueva revisión
de seguridad no deja hallazgos, `scripts\check.ps1` está en verde y la copia coincide con lo
instalado salvo el `install.ps1` corregido.

## Revisión posterior con `security-audit` (2026-12-20, tras la fusión)

Desde este día, todas las búsquedas de vulnerabilidades se hacen con la skill
`security-audit` (decisión del usuario). Para probarla, se pasó su *diff review* sobre este
mismo cambio ya fusionado (base: el primer padre de la fusión; cabeza: la punta de la rama),
sin modelo de amenazas. Paquete de 46 KB con los diffs de `install.ps1`, `runner.ps1`,
`Invoke-Admin.ps1` y `CLAUDE.md`. Revisión en la sesión y `gate.cjs` con código 0: **un
hallazgo medio, que no bloquea** (el `gate` bloquea desde `high`).

- **Hallazgo** (medio, confianza media, CWE-367): la carrera entre la comprobación y la
  creación de la carpeta, la misma que la revisión anterior dejó por debajo de su umbral (ver
  "Problemas encontrados"). Si otra cuenta sin administrador la gana, se queda con un handle
  con `WRITE_DAC` que los `icacls` y las comprobaciones con `Get-Acl` no ven. Tras la
  instalación, podría cambiar `runner.ps1` y conseguir administrador.
- **Decisión del usuario**: arreglarlo. Va en el prompt 10c (`fix/admin-install-atomic`):
  crear la carpeta con `CreateDirectoryW` y el descriptor protegido desde el primer momento.
- Comprobación de dependencias de la skill (`scan-deps.cjs --advisories --yes`) sobre ReWALL:
  28 crates públicos, 0 avisos.
