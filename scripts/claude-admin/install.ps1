# install.ps1 - Instala el ejecutor de trabajos de administrador para Claude Code.
# Se ejecuta UNA vez, elevado. Crea C:\ProgramData\ClaudeAdmin (solo administradores pueden
# modificarlo) y la tarea \Claude\AdminRunner (privilegios maximos, solo bajo demanda).
# Si C:\ProgramData\ClaudeAdmin ya existe, se niega: cualquier cuenta puede crear esa carpeta
# antes y darse permisos en ella. Para reinstalar, desinstalar antes.
# Desinstalar: Unregister-ScheduledTask -TaskPath '\Claude\' -TaskName 'AdminRunner' -Confirm:$false
#              Remove-Item -Recurse -Force C:\ProgramData\ClaudeAdmin   (ambos como administrador)
# Sale con 0 si instala (el log acaba en INSTALADO) y con 1 si falla (ERROR: ... en el log).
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

$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'
$SidUsers = 'S-1-5-32-545'
# Derechos que permiten escribir: WriteData, AppendData, WriteExtendedAttributes,
# DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions, TakeOwnership,
# GenericAll y GenericWrite.
$WriteMask = 0x500D0156
$FullMask = 0x1F01FF
$GenericAll = 0x10000000
$Files = @('runner.ps1', 'Invoke-Admin.ps1', 'README.md')
$Expected = @('allowed-roots.txt', 'audit.log', 'Invoke-Admin.ps1', 'README.md', 'runner.ps1')

# icacls con comprobacion de su codigo de salida.
function Invoke-Icacls {
    & icacls.exe @args | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw ('icacls ' + ($args -join ' ') + ' ha fallado con codigo ' + $LASTEXITCODE)
    }
}

# Problemas de permisos de la carpeta o de un archivo instalado. Lista vacia = correcto:
# dueno Administradores; SYSTEM y Administradores con control total; Usuarios sin ningun
# permiso de escritura, y ninguna otra cuenta.
function Get-AclProblems([string]$path) {
    $problems = @()
    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
        $problems += ($path + ': es un enlace')
    }
    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne $SidAdmins) { $problems += ($path + ': dueno ' + $owner) }
    $full = @{}
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($r in $rules) {
        $sid = $r.IdentityReference.Value
        $rights = [int64]$r.FileSystemRights
        $allow = $r.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
        if (@($SidSystem, $SidAdmins, $SidUsers) -notcontains $sid) {
            $problems += ($path + ': cuenta no permitida ' + $sid + ' (' + $r.FileSystemRights + ')')
        } elseif ($sid -eq $SidUsers) {
            if ($allow -and (($rights -band $WriteMask) -ne 0)) {
                $problems += ($path + ': Usuarios puede escribir (' + $r.FileSystemRights + ')')
            }
        } elseif ($allow -and ((($rights -band $FullMask) -eq $FullMask) -or (($rights -band $GenericAll) -ne 0))) {
            $full[$sid] = $true
        }
    }
    if (-not $full[$SidSystem]) { $problems += ($path + ': SYSTEM sin control total') }
    if (-not $full[$SidAdmins]) { $problems += ($path + ': Administradores sin control total') }
    return , $problems
}

$installed = $false
Start-Transcript -LiteralPath $LogFile -Force | Out-Null
try {
    $dir = $InstallDir
    if (-not $dir) {
        $dir = Join-Path $env:ProgramData 'ClaudeAdmin'
    } elseif (-not $NoTask) {
        throw '-InstallDir solo se admite con -NoTask (es para tests)'
    }
    $dir = [System.IO.Path]::GetFullPath($dir)

    # 1. La carpeta tiene que ser nueva. Si ya existe (o es un enlace, aunque este roto), otra
    #    cuenta pudo crearla y darse permisos que icacls /grant:r no quita. New-Item sin
    #    -Force falla si ya hay algo con ese nombre. No es atomico: una carpeta creada justo
    #    entre Test-Path y New-Item (microsegundos) se aceptaria; la comprobacion del paso 3
    #    detecta sus permisos, pero no un handle que otra cuenta tuviera ya abierto.
    if (Test-Path -LiteralPath $dir) {
        throw ($dir + ' ya existe. Para reinstalar, desinstala antes (ver la cabecera de install.ps1) y borra esa carpeta.')
    }
    New-Item -ItemType Directory -Path $dir -ErrorAction Stop | Out-Null

    # 2. Permisos antes de copiar nada: SYSTEM y Administradores, control total; Usuarios,
    #    solo leer y ejecutar. Asi un proceso sin elevar no puede cambiar el ejecutor ni borrar
    #    la auditoria.
    Invoke-Icacls $dir /inheritance:r /grant:r ('*' + $SidSystem + ':(OI)(CI)F') ('*' + $SidAdmins + ':(OI)(CI)F') ('*' + $SidUsers + ':(OI)(CI)RX')
    # Hasta ahora la carpeta heredaba los permisos de la de arriba, y en C:\ProgramData
    # Usuarios puede crear archivos dentro: si alguien ha metido algo, se para.
    $early = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)
    if ($early.Count -ne 0) {
        throw ($dir + ' no esta vacia tras ponerle los permisos: ' + (($early | ForEach-Object { $_.Name }) -join ', ') + '. Borrala y vuelve a instalar.')
    }

    foreach ($f in $Files) {
        Copy-Item -LiteralPath (Join-Path $SourceDir $f) -Destination (Join-Path $dir $f) -ErrorAction Stop
    }

    # Carpetas desde las que se aceptan scripts.
    $roots = @(Join-Path $env:LOCALAPPDATA 'ClaudeAdmin\jobs')
    foreach ($r in ($RepoRoots -split ';' | Where-Object { $_.Trim() -ne '' })) {
        $roots += (Join-Path $r.Trim() 'tests\admin')
    }
    Set-Content -LiteralPath (Join-Path $dir 'allowed-roots.txt') -Value $roots -Encoding UTF8 -ErrorAction Stop
    Set-Content -LiteralPath (Join-Path $dir 'audit.log') -Value '' -Encoding UTF8 -ErrorAction Stop

    Invoke-Icacls $dir /setowner ('*' + $SidAdmins) /T

    # 3. Comprobar el resultado antes de registrar la tarea: la carpeta no hereda permisos,
    #    solo tiene los archivos esperados y ni ella ni sus archivos dan permisos a otra cuenta
    #    ni dejan escribir a Usuarios.
    $problems = @()
    if (-not (Get-Acl -LiteralPath $dir -ErrorAction Stop).AreAccessRulesProtected) {
        $problems += ($dir + ': hereda permisos')
    }
    $problems += Get-AclProblems $dir
    $names = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop | ForEach-Object { $_.Name } | Sort-Object)
    if (($names -join ',') -ne (($Expected | Sort-Object) -join ',')) {
        $problems += ($dir + ': archivos inesperados: ' + ($names -join ', '))
    }
    foreach ($n in $names) {
        $problems += Get-AclProblems (Join-Path $dir $n)
    }
    if ($problems.Count -ne 0) {
        throw ('Permisos inseguros, no se instala. Borra ' + $dir + ' y vuelve a instalar. ' + ($problems -join '; '))
    }

    if (-not $NoTask) {
        New-Item -ItemType Directory -Force -Path (Join-Path $env:LOCALAPPDATA 'ClaudeAdmin\jobs') | Out-Null
        New-Item -ItemType Directory -Force -Path (Join-Path $env:LOCALAPPDATA 'ClaudeAdmin\results') | Out-Null

        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $runner = Join-Path $dir 'runner.ps1'
        $action = New-ScheduledTaskAction -Execute $ps -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$runner`""
        $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 2)
        Register-ScheduledTask -TaskPath '\Claude\' -TaskName 'AdminRunner' -Action $action -Principal $principal -Settings $settings -Description 'Ejecuta como administrador, sin aviso de UAC, los scripts que pide Claude Code desde las carpetas de C:\ProgramData\ClaudeAdmin\allowed-roots.txt. Auditoria en C:\ProgramData\ClaudeAdmin\audit.log.' -Force -ErrorAction Stop | Out-Host
    }

    Write-Output 'INSTALADO'
    $installed = $true
} catch {
    Write-Output ('ERROR: ' + ($_ | Out-String))
} finally {
    Stop-Transcript | Out-Null
}
if ($installed) { exit 0 }
exit 1
