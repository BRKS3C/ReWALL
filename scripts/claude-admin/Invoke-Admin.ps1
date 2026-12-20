# Invoke-Admin.ps1 - Ejecuta un script como administrador SIN aviso de UAC, a traves de la
# tarea programada \Claude\AdminRunner. Se llama desde una consola normal (sin elevar).
# Uso: powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script <ruta.ps1> [-TimeoutSec 600]
# El script debe estar en una carpeta de allowed-roots.txt. Devuelve su codigo de salida e
# imprime su salida estandar y de error.
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

param(
    [Parameter(Mandatory = $true)][string]$Script,
    [int]$TimeoutSec = 600
)

$ErrorActionPreference = 'Stop'
$taskPath = '\Claude\'
$taskName = 'AdminRunner'
$base = Join-Path $env:LOCALAPPDATA 'ClaudeAdmin'
$results = Join-Path $base 'results'
New-Item -ItemType Directory -Force -Path $results | Out-Null

$full = (Resolve-Path -LiteralPath $Script).Path
$id = '{0:yyyyMMdd-HHmmss}-{1}' -f (Get-Date), (Get-Random -Maximum 1000000)

# Si hay otro trabajo en marcha, esperar a que termine.
$deadline = (Get-Date).AddSeconds($TimeoutSec)
while ((Get-ScheduledTask -TaskPath $taskPath -TaskName $taskName).State -eq 'Running') {
    if ((Get-Date) -gt $deadline) { Write-Output 'TIMEOUT esperando a otro trabajo'; exit 124 }
    Start-Sleep -Milliseconds 500
}

Set-Content -LiteralPath (Join-Path $base 'request.txt') -Value @($id, $full) -Encoding UTF8
Start-ScheduledTask -TaskPath $taskPath -TaskName $taskName

$done = Join-Path $results "$id.done"
while (-not (Test-Path -LiteralPath $done)) {
    if ((Get-Date) -gt $deadline) { Write-Output "TIMEOUT: el trabajo $id sigue sin terminar"; exit 124 }
    Start-Sleep -Milliseconds 500
}

$status = (Get-Content -LiteralPath $done -Raw).Trim()
foreach ($ext in @('out', 'err')) {
    $f = Join-Path $results "$id.$ext"
    if ((Test-Path -LiteralPath $f) -and (Get-Item -LiteralPath $f).Length -gt 0) {
        Write-Output "----- $ext"
        Get-Content -LiteralPath $f
    }
}
Write-Output "----- trabajo $id terminado: $status"
if ($status -eq 'RECHAZADO') { exit 126 }
exit [int]$status
