# claude-admin-install.ps1 - Test de scripts\claude-admin\install.ps1 (necesita administrador).
# Se lanza con la tarea de administrador, desde una consola normal:
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script tests\admin\claude-admin-install.ps1 -TimeoutSec 300
# Usa install.ps1 -InstallDir <carpeta de %TEMP%> -NoTask: nunca toca C:\ProgramData\ClaudeAdmin
# ni la tarea \Claude\AdminRunner. Borra todo lo que crea al acabar.
# Imprime OK o FALLA por cada comprobacion y termina con exit 0 (todo OK) o exit 1.
#
# Caso A: la carpeta ya existe y otra cuenta se ha dado permiso (Todos:(OI)(CI)F), como podria
#         hacer cualquier cuenta en C:\ProgramData. install.ps1 tiene que negarse.
# Caso B: carpeta nueva. Instala, sin herencia, con Administradores de dueno, y solo SYSTEM y
#         Administradores con control total; Usuarios sin ningun permiso de escritura.
# Caso C: en lugar de la carpeta hay un enlace (junction) a otra carpeta. Tiene que negarse.
# Caso D: un vigilante en paralelo (un runspace) lee en bucle el dueno y la ACL de la carpeta
#         mientras install.ps1 la crea y la prepara. Nunca debe verla existir heredando
#         permisos, con un dueno que no sea Administradores ni con permisos de mas: otra cuenta
#         que la abriera en ese momento podria quedarse con un handle (WRITE_DAC) que ni icacls
#         ni Get-Acl ven. La carpeta tiene que nacer ya con sus permisos.
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

$ErrorActionPreference = 'Continue'

$SidEveryone = 'S-1-1-0'
$SidSystem = 'S-1-5-18'
$SidAdmins = 'S-1-5-32-544'
$SidUsers = 'S-1-5-32-545'
# Derechos que permiten escribir: WriteData, AppendData, WriteExtendedAttributes,
# DeleteSubdirectoriesAndFiles, WriteAttributes, Delete, ChangePermissions, TakeOwnership,
# GenericAll y GenericWrite.
$WriteMask = 0x500D0156
$FullMask = 0x1F01FF
$GenericAll = 0x10000000

$script:fails = 0
function Write-Check([string]$name, [bool]$ok, [string]$detail = '') {
    if ($ok) {
        Write-Output ('OK    ' + $name)
    } else {
        if ($detail) { $name = $name + ': ' + $detail }
        Write-Output ('FALLA ' + $name)
        $script:fails++
    }
}

# Problemas de un descriptor de seguridad (dueno y permisos). Lista vacia = correcto.
function Get-SecurityProblems([System.Security.AccessControl.FileSystemSecurity]$acl) {
    $problems = @()
    $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne $SidAdmins) { $problems += ('dueno ' + $owner) }
    $full = @{}
    $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($r in $rules) {
        $sid = $r.IdentityReference.Value
        $rights = [int64]$r.FileSystemRights
        $allow = $r.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
        if (@($SidSystem, $SidAdmins, $SidUsers) -notcontains $sid) {
            $problems += ('cuenta no permitida ' + $sid + ' (' + $r.FileSystemRights + ')')
        } elseif ($sid -eq $SidUsers) {
            if ($allow -and (($rights -band $WriteMask) -ne 0)) {
                $problems += ('Usuarios puede escribir (' + $r.FileSystemRights + ')')
            }
        } elseif ($allow -and ((($rights -band $FullMask) -eq $FullMask) -or (($rights -band $GenericAll) -ne 0))) {
            $full[$sid] = $true
        }
    }
    if (-not $full[$SidSystem]) { $problems += 'SYSTEM sin control total' }
    if (-not $full[$SidAdmins]) { $problems += 'Administradores sin control total' }
    return , $problems
}

# Problemas de permisos de una carpeta o archivo instalado. Lista vacia = correcto.
function Get-AclProblems([string]$path) {
    return , (Get-SecurityProblems (Get-Acl -LiteralPath $path))
}

# Vigilante del caso D, para un runspace aparte: mientras $state.Stop sea falso, lee en bucle
# el dueno y la ACL de $path y guarda en $state.States cada estado distinto (en SDDL, en el
# orden en que aparecen) y en $state.Seen cuantas veces la ha visto existir.
$Watcher = {
    param([string]$path, $state)
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $last = ''
    $state.Started = $true
    while (-not $state.Stop) {
        if (-not [System.IO.Directory]::Exists($path)) { continue }
        try {
            $sddl = [System.IO.Directory]::GetAccessControl($path, $sections).GetSecurityDescriptorSddlForm($sections)
        } catch {
            $sddl = 'ERROR ' + $_.Exception.Message
        }
        $state.Seen++
        if ($sddl -ne $last -and $state.States.Count -lt 50) {
            [void]$state.States.Add($sddl)
            $last = $sddl
        }
    }
}

# Problemas de un estado que ha visto el vigilante: que no se pudiera leer, que herede
# permisos o que su dueno o sus permisos no sean los de la instalacion.
function Get-StateProblems([string]$sddl) {
    if ($sddl.StartsWith('ERROR ')) { return , @('no se pudo leer: ' + $sddl) }
    $sec = New-Object System.Security.AccessControl.DirectorySecurity
    $sec.SetSecurityDescriptorSddlForm($sddl)
    $problems = @()
    if (-not $sec.AreAccessRulesProtected) { $problems += 'hereda permisos' }
    $problems += Get-SecurityProblems $sec
    return , $problems
}

function Test-Everyone([string]$path) {
    $acl = Get-Acl -LiteralPath $path
    foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($r.IdentityReference.Value -eq $SidEveryone -and
            ([int64]$r.FileSystemRights -band $FullMask) -eq $FullMask) { return $true }
    }
    return $false
}

function Test-Installed([string]$log) {
    if (-not (Test-Path -LiteralPath $log)) { return $false }
    return [bool](Select-String -LiteralPath $log -Pattern '^INSTALADO\s*$' -Quiet)
}

# Ejecuta install.ps1 en una carpeta de prueba y devuelve su codigo de salida.
function Invoke-Install([string]$dir, [string]$log) {
    $out = & $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $install `
        -SourceDir $src -RepoRoots $repo -LogFile $log -InstallDir $dir -NoTask
    $code = $LASTEXITCODE
    foreach ($l in @($out)) { Write-Host ('      | ' + $l) }
    return $code
}

$principal = New-Object System.Security.Principal.WindowsPrincipal(
    [System.Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Output 'FALLA este test necesita administrador: lanzalo con Invoke-Admin.ps1'
    exit 1
}

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$src = Join-Path $repo 'scripts\claude-admin'
$install = Join-Path $src 'install.ps1'
$ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$work = Join-Path $env:TEMP ('rewall-claude-admin-test-' + [guid]::NewGuid().ToString('N'))
$copied = @('runner.ps1', 'Invoke-Admin.ps1', 'README.md')
$expected = @('allowed-roots.txt', 'audit.log', 'Invoke-Admin.ps1', 'README.md', 'runner.ps1')

try {
    New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null

    # --- Caso A: la carpeta ya existe con Todos:(OI)(CI)F -----------------------------
    Write-Output '--- Caso A: carpeta que ya existe con Todos:(OI)(CI)F'
    $dirA = Join-Path $work 'A\ClaudeAdmin'
    $logA = Join-Path $work 'A.log'
    New-Item -ItemType Directory -Path $dirA -ErrorAction Stop | Out-Null
    & icacls.exe $dirA /grant ('*' + $SidEveryone + ':(OI)(CI)F') | Out-Null
    Write-Check 'A: preparacion, Todos con control total en la carpeta' (Test-Everyone $dirA)
    $codeA = Invoke-Install $dirA $logA
    Write-Check 'A: codigo de salida distinto de 0' ($codeA -ne 0) ('codigo ' + $codeA)
    Write-Check 'A: ninguna linea INSTALADO en el log' (-not (Test-Installed $logA))
    Write-Check 'A: ningun runner.ps1 copiado' (-not (Test-Path -LiteralPath (Join-Path $dirA 'runner.ps1')))

    # --- Caso B: carpeta nueva ---------------------------------------------------------
    Write-Output '--- Caso B: carpeta nueva'
    $dirB = Join-Path $work 'B\ClaudeAdmin'
    $logB = Join-Path $work 'B.log'
    New-Item -ItemType Directory -Path (Join-Path $work 'B') -ErrorAction Stop | Out-Null
    $codeB = Invoke-Install $dirB $logB
    Write-Check 'B: codigo de salida 0' ($codeB -eq 0) ('codigo ' + $codeB)
    Write-Check 'B: linea INSTALADO en el log' (Test-Installed $logB)
    if (Test-Path -LiteralPath $dirB) {
        $item = Get-Item -LiteralPath $dirB -Force
        Write-Check 'B: la carpeta no es un enlace' (-not ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint))
        $acl = Get-Acl -LiteralPath $dirB
        Write-Check 'B: la carpeta no hereda permisos (AreAccessRulesProtected)' $acl.AreAccessRulesProtected
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        Write-Check 'B: dueno de la carpeta, Administradores (S-1-5-32-544)' ($owner -eq $SidAdmins) ('dueno ' + $owner)
        $p = Get-AclProblems $dirB
        Write-Check 'B: permisos de la carpeta' ($p.Count -eq 0) ($p -join '; ')

        $names = @(Get-ChildItem -LiteralPath $dirB -Force | ForEach-Object { $_.Name } | Sort-Object)
        Write-Check 'B: solo los archivos esperados' ((($names -join ',') -eq (($expected | Sort-Object) -join ','))) ($names -join ',')
        foreach ($f in $expected) {
            $path = Join-Path $dirB $f
            if (-not (Test-Path -LiteralPath $path)) { Write-Check ('B: ' + $f + ' existe') $false; continue }
            $p = Get-AclProblems $path
            Write-Check ('B: permisos y dueno de ' + $f) ($p.Count -eq 0) ($p -join '; ')
        }
        # Quien puede leer audit.log puede abrirlo sin compartir la escritura y parar el ejecutor.
        $log = Join-Path $dirB 'audit.log'
        if (Test-Path -LiteralPath $log) {
            $readers = @((Get-Acl -LiteralPath $log).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
                Where-Object { @($SidSystem, $SidAdmins) -notcontains $_.IdentityReference.Value })
            Write-Check 'B: audit.log, solo SYSTEM y Administradores' ($readers.Count -eq 0) (($readers | ForEach-Object { $_.IdentityReference.Value + ' (' + $_.FileSystemRights + ')' }) -join '; ')
        }
        foreach ($f in $copied) {
            $path = Join-Path $dirB $f
            if (-not (Test-Path -LiteralPath $path)) { continue }
            $same = (Get-FileHash -LiteralPath $path).Hash -eq (Get-FileHash -LiteralPath (Join-Path $src $f)).Hash
            Write-Check ('B: ' + $f + ' identico a la copia del repositorio') $same
        }
    } else {
        Write-Check 'B: la carpeta existe' $false
    }

    # --- Caso C: en lugar de la carpeta hay un enlace (junction) -----------------------
    Write-Output '--- Caso C: junction en lugar de la carpeta'
    $targetC = Join-Path $work 'C\destino'
    $dirC = Join-Path $work 'C\ClaudeAdmin'
    $logC = Join-Path $work 'C.log'
    New-Item -ItemType Directory -Path $targetC -ErrorAction Stop | Out-Null
    New-Item -ItemType Junction -Path $dirC -Target $targetC -ErrorAction Stop | Out-Null
    $codeC = Invoke-Install $dirC $logC
    Write-Check 'C: codigo de salida distinto de 0' ($codeC -ne 0) ('codigo ' + $codeC)
    Write-Check 'C: ninguna linea INSTALADO en el log' (-not (Test-Installed $logC))
    Write-Check 'C: ningun runner.ps1 copiado en el destino del enlace' (-not (Test-Path -LiteralPath (Join-Path $targetC 'runner.ps1')))

    # --- Caso D: un vigilante en paralelo mientras se crea la carpeta ------------------
    Write-Output '--- Caso D: vigilante en paralelo mientras install.ps1 crea la carpeta'
    $dirD = Join-Path $work 'D\ClaudeAdmin'
    $logD = Join-Path $work 'D.log'
    New-Item -ItemType Directory -Path (Join-Path $work 'D') -ErrorAction Stop | Out-Null
    $state = [hashtable]::Synchronized(@{
            Started = $false; Stop = $false; Seen = 0
            States = New-Object System.Collections.ArrayList
        })
    $watchRs = [runspacefactory]::CreateRunspace()
    $watchRs.Open()
    $watchPs = [powershell]::Create()
    $watchPs.Runspace = $watchRs
    [void]$watchPs.AddScript($Watcher).AddArgument($dirD).AddArgument($state)
    $watchHandle = $watchPs.BeginInvoke()
    $deadline = (Get-Date).AddSeconds(30)
    while (-not $state.Started -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 10 }
    Write-Check 'D: el vigilante esta en marcha antes de instalar' $state.Started
    try {
        $codeD = Invoke-Install $dirD $logD
    } finally {
        $state.Stop = $true
        [void]$watchPs.EndInvoke($watchHandle)
        $watchPs.Dispose()
        $watchRs.Close()
    }
    Write-Check 'D: codigo de salida 0' ($codeD -eq 0) ('codigo ' + $codeD)
    Write-Check 'D: linea INSTALADO en el log' (Test-Installed $logD)
    Write-Host ('      | lecturas con la carpeta existente: ' + $state.Seen + '; estados distintos: ' + $state.States.Count)
    foreach ($s in $state.States) { Write-Host ('      | ' + $s) }
    Write-Check 'D: el vigilante ha visto la carpeta' ($state.Seen -gt 0) 'ninguna lectura con la carpeta existente'
    $bad = @()
    foreach ($s in $state.States) {
        $p = Get-StateProblems $s
        if ($p.Count -ne 0) { $bad += ($s + ' -> ' + ($p -join ', ')) }
    }
    Write-Check 'D: nunca la ha visto heredando permisos, con otro dueno ni con permisos de mas' ($bad.Count -eq 0) ($bad -join ' | ')
} catch {
    Write-Check 'el test se ha ejecutado entero' $false ($_ | Out-String).Trim()
} finally {
    # El enlace se borra primero y solo el enlace: Remove-Item -Recurse lo seguiria.
    $link = Join-Path $work 'C\ClaudeAdmin'
    if (Test-Path -LiteralPath $link) { [System.IO.Directory]::Delete($link, $false) }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Check 'sin restos en %TEMP%' (-not (Test-Path -LiteralPath $work)) $work

if ($script:fails -eq 0) {
    Write-Output 'RESULTADO: todo OK'
    exit 0
}
Write-Output ('RESULTADO: ' + $script:fails + ' comprobaciones fallan')
exit 1
