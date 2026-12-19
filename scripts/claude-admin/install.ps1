# install.ps1 - Instala el ejecutor de trabajos de administrador para Claude Code.
# Se ejecuta UNA vez, elevado. Crea C:\ProgramData\ClaudeAdmin (solo administradores pueden
# modificarlo) y la tarea \Claude\AdminRunner (privilegios maximos, solo bajo demanda).
# Desinstalar: Unregister-ScheduledTask -TaskPath '\Claude\' -TaskName 'AdminRunner' -Confirm:$false
#              Remove-Item -Recurse -Force C:\ProgramData\ClaudeAdmin   (ambos como administrador)
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

param(
    [Parameter(Mandatory = $true)][string]$SourceDir,
    [Parameter(Mandatory = $true)][string]$RepoRoots,   # separadas por ';'
    [Parameter(Mandatory = $true)][string]$LogFile,
    # Solo para tests (tests\admin\claude-admin-install.ps1): instala en otra carpeta, sin
    # registrar la tarea ni crear las carpetas de %LOCALAPPDATA%.
    [string]$InstallDir = '',
    [switch]$NoTask
)

$ErrorActionPreference = 'Continue'
Start-Transcript -LiteralPath $LogFile -Force | Out-Null
try {
    $dir = $InstallDir
    if (-not $dir) {
        $dir = Join-Path $env:ProgramData 'ClaudeAdmin'
    } elseif (-not $NoTask) {
        throw '-InstallDir solo se admite con -NoTask (es para tests)'
    }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    foreach ($f in @('runner.ps1', 'Invoke-Admin.ps1', 'README.md')) {
        Copy-Item -LiteralPath (Join-Path $SourceDir $f) -Destination $dir -Force
    }

    # Carpetas desde las que se aceptan scripts.
    $roots = @(Join-Path $env:LOCALAPPDATA 'ClaudeAdmin\jobs')
    foreach ($r in ($RepoRoots -split ';' | Where-Object { $_.Trim() -ne '' })) {
        $roots += (Join-Path $r.Trim() 'tests\admin')
    }
    Set-Content -LiteralPath (Join-Path $dir 'allowed-roots.txt') -Value $roots -Encoding UTF8
    if (-not (Test-Path -LiteralPath (Join-Path $dir 'audit.log'))) {
        Set-Content -LiteralPath (Join-Path $dir 'audit.log') -Value '' -Encoding UTF8
    }

    # Permisos: SYSTEM y Administradores, control total; Usuarios, solo leer y ejecutar.
    # Asi un proceso sin elevar no puede cambiar el ejecutor ni borrar la auditoria.
    & icacls.exe $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Host
    & icacls.exe $dir /setowner '*S-1-5-32-544' /T | Out-Host

    if (-not $NoTask) {
        New-Item -ItemType Directory -Force -Path (Join-Path $env:LOCALAPPDATA 'ClaudeAdmin\jobs') | Out-Null
        New-Item -ItemType Directory -Force -Path (Join-Path $env:LOCALAPPDATA 'ClaudeAdmin\results') | Out-Null

        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $runner = Join-Path $dir 'runner.ps1'
        $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$runner`""
        $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
        Register-ScheduledTask -TaskPath '\Claude\' -TaskName 'AdminRunner' -Action $action -Principal $principal -Settings $settings -Description 'Ejecuta como administrador, sin aviso de UAC, los scripts que pide Claude Code desde las carpetas de C:\ProgramData\ClaudeAdmin\allowed-roots.txt. Auditoria en C:\ProgramData\ClaudeAdmin\audit.log.' -Force | Out-Host
    }

    Write-Output 'INSTALADO'
} catch {
    Write-Output ('ERROR: ' + ($_ | Out-String))
} finally {
    Stop-Transcript | Out-Null
}
