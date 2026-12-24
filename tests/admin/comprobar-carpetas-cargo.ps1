# comprobar-carpetas-cargo.ps1 - Lo lanza run-admin-tests.ps1 antes de llamar a cargo como
# administrador.
# cargo obedece .cargo\config(.toml), y rustup rust-toolchain(.toml), de la carpeta de trabajo y de
# TODAS las de arriba hasta la raiz de la unidad: quien pueda escribir o crear alguno ejecuta codigo
# como administrador. Desde -Path hacia arriba:
#  - la carpeta: dueno de confianza y nadie mas puede crear archivos, borrar ni cambiar permisos o
#    dueno. Crear subcarpetas si se admite (C:\ lo deja a cualquier cuenta), y entonces:
#  - .cargo: si no esta y otra cuenta puede crearlo, se crea vacio y protegido. Si esta, es una
#    carpeta (no un enlace), de dueno de confianza y sin escritura ajena; igual config y config.toml.
#  - rust-toolchain y rust-toolchain.toml, si existen: lo mismo.
# De confianza: SYSTEM, Administradores, TrustedInstaller y el usuario actual.
# Sale con 0 si todo esta bien. En el primer problema escribe "INSEGURO: ..." y sale con 1.
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

param(
    [Parameter(Mandatory = $true)][string]$Path,
    # Solo para tests: la ultima carpeta que se mira.
    [string]$StopAt = '',
    # Solo para tests: el SID que se toma por el del usuario actual.
    [string]$UserSid = ''
)

$ErrorActionPreference = 'Stop'

# Derechos que permiten escribir en un archivo o en .cargo: WriteData, AppendData,
# WriteExtendedAttributes, DeleteSubdirectoriesAndFiles, WriteAttributes, Delete,
# ChangePermissions, TakeOwnership, GenericAll y GenericWrite.
$WriteMask = 0x500D0156
# En una carpeta de las de arriba: crear archivos, borrar (ella o lo de dentro), cambiar permisos o
# dueno, GenericAll y GenericWrite. Crear subcarpetas, no: se trata aparte.
$FolderMask = 0x500D0042
# Crear subcarpetas: AppendData, GenericAll y GenericWrite.
$CreateDirMask = 0x50000004
# Con el que se crea .cargo: sin herencia; SYSTEM y Administradores, control total; Usuarios, leer.
$DirSddl = 'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'

# La primera cuenta ajena a la que la ACL de $path da algo de $mask, o $null. Las reglas de solo
# herencia no se aplican a la propia carpeta; con -Inherited cuentan ($WriteMask): las tendra lo que
# se cree dentro.
function Get-Stranger([string]$path, [int64]$mask, [switch]$Inherited) {
    $rules = (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($r in $rules) {
        if ($r.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
        $inheritOnly = [bool]($r.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly)
        if ($inheritOnly -and -not $Inherited) { continue }
        $sid = $r.IdentityReference.Value
        # S-1-3-4, "derechos del propietario": el dueno ya se comprueba. S-1-3-0, CREATOR OWNER:
        # solo se hereda, y para quien crea, que es de confianza.
        if ($script:trusted -contains $sid -or $sid -eq 'S-1-3-4' -or $sid -eq 'S-1-3-0') { continue }
        $wanted = if ($inheritOnly) { $WriteMask } else { $mask }
        if ([int64]$r.FileSystemRights -band $wanted) { return "$sid ($($r.FileSystemRights))" }
    }
    return $null
}

function Get-Problem([string]$path, [int64]$mask, [switch]$Inherited) {
    $owner = (Get-Acl -LiteralPath $path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($script:trusted -notcontains $owner) { return "$path : su dueno es otra cuenta ($owner)" }
    $stranger = Get-Stranger $path $mask -Inherited:$Inherited
    if ($stranger) { return "$path : puede escribir $stranger" }
    return $null
}

# Un archivo que cargo o rustup leen, si existe.
function Get-FileProblem([string]$path) {
    $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { return "$path : es un enlace" }
    return Get-Problem $path $WriteMask
}

function Get-CargoProblem([string]$dir) {
    $cargo = Join-Path $dir '.cargo'
    $item = Get-Item -LiteralPath $cargo -Force -ErrorAction SilentlyContinue
    if (-not $item) {
        if (-not (Get-Stranger $dir $CreateDirMask)) { return $null }
        $security = New-Object System.Security.AccessControl.DirectorySecurity
        $security.SetSecurityDescriptorSddlForm($DirSddl, [System.Security.AccessControl.AccessControlSections]::Access)
        # Nace ya con sus permisos. Si otro se ha adelantado, esto no falla: se ve abajo, en el dueno.
        [void][System.IO.Directory]::CreateDirectory($cargo, $security)
        Write-Host "Creada $cargo, protegida: otra cuenta podia crearla."
        $item = Get-Item -LiteralPath $cargo -Force
    }
    if (-not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        return "$cargo : no es una carpeta normal (un archivo o un enlace)"
    }
    $problem = Get-Problem $cargo $WriteMask
    foreach ($name in @('config', 'config.toml')) {
        if (-not $problem) { $problem = Get-FileProblem (Join-Path $cargo $name) }
    }
    return $problem
}

try {
    if (-not $UserSid) { $UserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    $script:trusted = @(
        'S-1-5-18',
        'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        $UserSid)

    $dir = [System.IO.Path]::GetFullPath($Path)
    # La primera es el repositorio: lo que se escriba dentro (git pull) se compila como administrador.
    $first = $true
    while ($dir) {
        $problem = Get-Problem $dir $FolderMask -Inherited:$first
        $first = $false
        if (-not $problem) { $problem = Get-CargoProblem $dir }
        foreach ($name in @('rust-toolchain', 'rust-toolchain.toml')) {
            if (-not $problem) { $problem = Get-FileProblem (Join-Path $dir $name) }
        }
        if ($problem) {
            Write-Host "INSEGURO: $problem"
            exit 1
        }
        if ($StopAt -and $dir.TrimEnd('\') -eq [System.IO.Path]::GetFullPath($StopAt).TrimEnd('\')) { break }
        $dir = [System.IO.Path]::GetDirectoryName($dir)
    }
}
catch {
    Write-Host "INSEGURO: no se ha podido comprobar: $_"
    exit 1
}
exit 0
