# runner.ps1 - Ejecutor de trabajos de administrador para Claude Code.
# Lo lanza la tarea programada \Claude\AdminRunner (privilegios maximos, sin aviso de UAC).
# Lee la peticion de %LOCALAPPDATA%\ClaudeAdmin\request.txt (linea 1: id, linea 2: ruta del
# script), comprueba que el script esta en una carpeta permitida (allowed-roots.txt), lo
# ejecuta y deja la salida en %LOCALAPPDATA%\ClaudeAdmin\results\<id>.*
# Todo queda en audit.log, que solo pueden modificar los administradores.
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$audit = Join-Path $here 'audit.log'
$base = Join-Path $env:LOCALAPPDATA 'ClaudeAdmin'
$request = Join-Path $base 'request.txt'
$results = Join-Path $base 'results'

# Devuelve $false si no se ha podido anotar (por ejemplo, con audit.log abierto por otro).
function Write-Audit([string]$msg) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
    try {
        Add-Content -LiteralPath $audit -Value $line -Encoding UTF8 -ErrorAction Stop
        return $true
    } catch {
        return $false
    }
}

if (-not (Test-Path -LiteralPath $request)) { $null = Write-Audit 'SIN PETICION'; exit 1 }
$lines = @(Get-Content -LiteralPath $request -Encoding UTF8)
Remove-Item -LiteralPath $request -Force
if ($lines.Count -lt 2) { $null = Write-Audit 'PETICION MAL FORMADA'; exit 1 }
$id = $lines[0].Trim()
$script = $lines[1].Trim()
if ($id -notmatch '^[A-Za-z0-9_-]{1,64}$') { $null = Write-Audit 'ID NO VALIDO'; exit 1 }

New-Item -ItemType Directory -Force -Path $results | Out-Null
$done = Join-Path $results "$id.done"

$full = $null
try { $full = [System.IO.Path]::GetFullPath($script) } catch { $full = $null }
$item = $null
if ($full) { $item = Get-Item -LiteralPath $full -ErrorAction SilentlyContinue }
$isFile = $item -and -not $item.PSIsContainer -and $item.Extension -eq '.ps1' -and
    -not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)

$inRoot = $false
$roots = @(Get-Content -LiteralPath (Join-Path $here 'allowed-roots.txt') -Encoding UTF8 |
    Where-Object { $_.Trim() -ne '' })
foreach ($r in $roots) {
    $root = [System.IO.Path]::GetFullPath($r.Trim()).TrimEnd('\') + '\'
    if ($full -and $full.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        $inRoot = $true
    }
}

if (-not ($isFile -and $inRoot)) {
    $null = Write-Audit "RECHAZADO $id $script"
    Set-Content -LiteralPath $done -Value 'RECHAZADO' -Encoding ASCII
    exit 1
}

$out = Join-Path $results "$id.out"
$err = Join-Path $results "$id.err"
# Sin anotarlo no se ejecuta: nadie puede hacer que un trabajo quede sin registrar.
if (-not (Write-Audit "INICIO $id $full")) {
    Set-Content -LiteralPath $err -Value 'No se ha podido anotar en audit.log: no se ejecuta.' -Encoding ASCII
    Set-Content -LiteralPath $done -Value 'RECHAZADO' -Encoding ASCII
    exit 1
}
$code = 1
try {
    $p = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$full`"") `
        -WorkingDirectory (Split-Path -Parent $full) `
        -RedirectStandardOutput $out -RedirectStandardError $err `
        -NoNewWindow -Wait -PassThru
    $code = $p.ExitCode
} catch {
    Add-Content -LiteralPath $err -Value ($_ | Out-String)
}
$null = Write-Audit "FIN $id codigo $code"
Set-Content -LiteralPath $done -Value "$code" -Encoding ASCII
exit 0
