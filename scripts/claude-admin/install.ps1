# install.ps1 - Instala el ejecutor de trabajos de administrador para Claude Code.
# Se ejecuta UNA vez, elevado. Crea C:\ProgramData\ClaudeAdmin (solo administradores pueden
# modificarlo) y la tarea \Claude\AdminRunner (privilegios maximos, solo bajo demanda).
# Si C:\ProgramData\ClaudeAdmin ya existe, se niega: cualquier cuenta puede crear esa carpeta
# antes y darse permisos en ella. Para reinstalar, desinstalar antes.
# Tambien se niega si en una carpeta de -RepoRoots (o en una de arriba) puede escribir otra
# cuenta: sus scripts se ejecutarian como administrador.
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
# Descriptor con el que nace la carpeta: dueno Administradores; sin herencia (P); SYSTEM y
# Administradores, control total; Usuarios, solo leer y ejecutar (0x1200a9). Lo heredan los
# archivos que se crean dentro (OICI).
$DirSddl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
$ErrorAlreadyExists = 183

# CreateDirectoryW con un descriptor de seguridad: crea la carpeta y le pone los permisos en
# la misma operacion, y falla si ya hay algo con ese nombre (carpeta, archivo o enlace, aunque
# este roto) en lugar de reutilizarlo, como hacen New-Item y Directory.CreateDirectory.
# Se compila con Add-Type dentro del try, para que un fallo quede en el log.
$AtomicDirSource = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class ClaudeAdminAtomicDir
{
    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor, uint stringSdRevision,
        out IntPtr securityDescriptor, IntPtr securityDescriptorSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern bool CreateDirectoryW(string pathName, ref SECURITY_ATTRIBUTES securityAttributes);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern IntPtr LocalFree(IntPtr mem);

    // Crea la carpeta con el descriptor del SDDL. Devuelve 0 si la ha creado o el codigo de
    // error de Win32 de CreateDirectoryW (183 = ya existe). Lanza si el SDDL no es valido.
    public static int Create(string path, string sddl)
    {
        IntPtr sd;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out sd, IntPtr.Zero))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "SDDL no valido: " + sddl);
        }
        try
        {
            SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
            sa.lpSecurityDescriptor = sd;
            sa.bInheritHandle = 0;
            if (CreateDirectoryW(path, ref sa))
            {
                return 0;
            }
            return Marshal.GetLastWin32Error();
        }
        finally
        {
            LocalFree(sd);
        }
    }
}
'@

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

# Derechos con los que otra cuenta cambia lo de una carpeta de arriba: crear archivos, borrar (ella
# o lo de dentro), cambiar permisos o dueno, GenericAll y GenericWrite. Crear subcarpetas, no (C:\
# lo deja a cualquier cuenta); y crearlas: AppendData, GenericAll y GenericWrite.
$FolderMask = 0x500D0042
$CreateDirMask = 0x50000004

# Por que otra cuenta podria poner un script en $root (una carpeta desde la que se aceptan), o
# $null. De confianza: SYSTEM, Administradores, TrustedInstaller y el usuario que instala. Si la
# raiz aun no existe, en la primera carpeta que si tampoco puede poder crearla otra cuenta. En esa
# primera carpeta cuentan tambien las reglas de solo herencia: las tendra lo que se cree dentro.
function Get-RootProblem([string]$root) {
    $trusted = @($SidSystem, $SidAdmins,
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    $dir = [System.IO.Path]::GetFullPath($root)
    $mask = $WriteMask
    while (-not (Test-Path -LiteralPath $dir)) {
        $dir = [System.IO.Path]::GetDirectoryName($dir)
        if (-not $dir) { return ($root + ': no existe la unidad') }
        $mask = $FolderMask -bor $CreateDirMask
    }
    $first = $true
    while ($dir) {
        $item = Get-Item -LiteralPath $dir -Force -ErrorAction Stop
        if (@('Junction', 'SymbolicLink') -contains $item.LinkType) {
            return ($dir + ': es un enlace; usa la ruta real')
        }
        $acl = Get-Acl -LiteralPath $dir -ErrorAction Stop
        $owner = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        if ($trusted -notcontains $owner) { return ($dir + ': su dueno es otra cuenta (' + $owner + ')') }
        foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($r.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            $inheritOnly = [bool]($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)
            if ($inheritOnly -and -not $first) { continue }
            $sid = $r.IdentityReference.Value
            # S-1-3-4, "derechos del propietario": el dueno ya se comprueba. S-1-3-0, CREATOR OWNER:
            # solo se hereda, y para quien crea, que es de confianza.
            if ($trusted -contains $sid -or $sid -eq 'S-1-3-4' -or $sid -eq 'S-1-3-0') { continue }
            $wanted = if ($inheritOnly) { $WriteMask } else { $mask }
            if ([int64]$r.FileSystemRights -band $wanted) {
                return ($dir + ': puede escribir ' + $sid + ' (' + $r.FileSystemRights + ')')
            }
        }
        $dir = [System.IO.Path]::GetDirectoryName($dir)
        $mask = $FolderMask
        $first = $false
    }
    return $null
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
    Add-Type -TypeDefinition $AtomicDirSource -ErrorAction Stop

    # Carpetas desde las que se aceptan scripts. Antes de crear nada: en ninguna puede escribir
    # otra cuenta.
    $roots = @(Join-Path $env:LOCALAPPDATA 'ClaudeAdmin\jobs')
    foreach ($r in ($RepoRoots -split ';' | Where-Object { $_.Trim() -ne '' })) {
        $roots += (Join-Path $r.Trim() 'tests\admin')
    }
    foreach ($r in $roots) {
        $problem = Get-RootProblem $r
        if ($problem) { throw ('INSEGURO: ' + $problem) }
    }

    # 1. La carpeta tiene que ser nueva, y nace ya con sus permisos ($DirSddl), en una sola
    #    operacion atomica (CreateDirectoryW). Si ya hay algo con ese nombre (carpeta, archivo o
    #    enlace, aunque este roto), otra cuenta pudo crearlo, darse permisos que icacls no quita
    #    o guardarse un handle abierto que Get-Acl no ve: falla con 183 y no se instala. Como
    #    no hay comprobacion previa, no queda ninguna ventana entre comprobar y crear, ni un
    #    momento en que la carpeta herede los permisos de C:\ProgramData (donde Usuarios puede
    #    crear archivos). Asi un proceso sin elevar no puede cambiar el ejecutor ni borrar la
    #    auditoria. Cualquier otro error (por ejemplo, que no exista la carpeta de arriba)
    #    tambien para la instalacion.
    $err = [ClaudeAdminAtomicDir]::Create($dir, $DirSddl)
    if ($err -eq $ErrorAlreadyExists) {
        throw ($dir + ' ya existe. Para reinstalar, desinstala antes (ver la cabecera de install.ps1) y borra esa carpeta.')
    }
    if ($err -ne 0) {
        throw ('No se ha podido crear ' + $dir + ': ' + (New-Object System.ComponentModel.Win32Exception($err)).Message + ' (codigo ' + $err + ')')
    }

    # 2. Con esos permisos, solo SYSTEM y Administradores pueden crear algo dentro. Se
    #    comprueba igual que esta vacia antes de copiar nada.
    $early = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)
    if ($early.Count -ne 0) {
        throw ($dir + ' no esta vacia recien creada: ' + (($early | ForEach-Object { $_.Name }) -join ', ') + '. Borrala y vuelve a instalar.')
    }

    foreach ($f in $Files) {
        Copy-Item -LiteralPath (Join-Path $SourceDir $f) -Destination (Join-Path $dir $f) -ErrorAction Stop
    }

    Set-Content -LiteralPath (Join-Path $dir 'allowed-roots.txt') -Value $roots -Encoding UTF8 -ErrorAction Stop
    Set-Content -LiteralPath (Join-Path $dir 'audit.log') -Value '' -Encoding UTF8 -ErrorAction Stop

    Invoke-Icacls $dir /setowner ('*' + $SidAdmins) /T

    # audit.log, ni leerlo: quien lo abra sin compartir la escritura deja parado el ejecutor.
    Invoke-Icacls (Join-Path $dir 'audit.log') /inheritance:r /grant:r ('*' + $SidSystem + ':F') ('*' + $SidAdmins + ':F')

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
