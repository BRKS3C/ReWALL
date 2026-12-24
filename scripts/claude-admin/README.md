# ClaudeAdmin — trabajos de administrador sin aviso de UAC

Lo instaló Claude Code el 2026-12-18 a petición del usuario, para no tener que aceptar avisos
de UAC en ReWALL y ProDOCS.

- **Tarea**: `\Claude\AdminRunner`, con privilegios máximos y solo bajo demanda (sin
  desencadenadores). Ejecuta `runner.ps1`.
- **Uso** (desde una consola normal):
  `powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script <ruta.ps1>`
- **Qué acepta**: solo scripts `.ps1` dentro de las carpetas de `allowed-roots.txt`
  (`%LOCALAPPDATA%\ClaudeAdmin\jobs` y `tests\admin` de cada repositorio).
- **Salida**: `%LOCALAPPDATA%\ClaudeAdmin\results\<id>.out`, `.err` y `.done` (código de
  salida).
- **Auditoría**: `audit.log`, en esta carpeta. Solo los administradores pueden modificar esta
  carpeta, y solo ellos pueden leer `audit.log`. Si no se puede anotar un trabajo, no se
  ejecuta.
- **Riesgo**: cualquier programa que se ejecute con este usuario podría escribir un script en
  esas carpetas y lanzar la tarea, y obtendría administrador sin aviso.
- **Desinstalar** (como administrador):
  `Unregister-ScheduledTask -TaskPath '\Claude\' -TaskName 'AdminRunner' -Confirm:$false`
  y `Remove-Item -Recurse -Force C:\ProgramData\ClaudeAdmin`.
