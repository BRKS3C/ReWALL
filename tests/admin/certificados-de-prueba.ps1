# Certificados de prueba para los tests de firma de tests/admin/firma.rs (prompt 14c5).
#
# Lo lanza el propio test, ya elevado (no la tarea \Claude\AdminRunner), con:
#   powershell -NoProfile -ExecutionPolicy Bypass -File certificados-de-prueba.ps1 -Action <accion> [-Dir <carpeta>]
#
# Acciones:
# - Crear: crea en Cert:\CurrentUser\My, con su clave, estos certificados de prueba:
#     R1  raiz 'CN=ReWALL prueba raiz 1'           I1, I2  CA intermedias de R1
#     A   'CN=ReWALL prueba firmante, O=ReWALL pruebas A, C=ES', de I1
#     A2  el mismo nombre que A, de I2 (otra clave y otra CA, la misma raiz)
#     B   'CN=ReWALL prueba firmante, O=ReWALL pruebas B, C=ES', de I1 (el mismo nombre simple)
#     R2  raiz 'CN=ReWALL prueba raiz 2'           C   el mismo nombre que A, de R2
#     U   'CN=ReWALL prueba usuario', que se firma a si mismo
#   Firma los archivos de <Dir>\firmar.txt (una linea por archivo: "<certificado><TAB><ruta>",
#   rutas dentro de <Dir>), sin sello de tiempo (sin red). Despues BORRA los certificados y sus
#   claves de Cert:\CurrentUser\My: nadie puede firmar nada mas con ellos. Por ultimo confia en
#   las raices: R1 y R2 en el almacen Root de la maquina y U solo en el del usuario, escrito
#   directamente en el registro (HKCU\...\SystemCertificates\Root\Certificates), como lo haria un
#   programa de la cuenta. Apunta en <Dir>\raices.txt lo que hay que quitar.
# - Quitar: quita lo que dice <Dir>\raices.txt y cualquier resto (ver Comprobar).
# - Comprobar: cuenta los certificados de prueba (sujeto con 'ReWALL prueba') que quedan en los
#   almacenes del usuario y de la maquina y en el registro. Escribe "CERTIFICADOS DE PRUEBA: <n>".
#
# Sale con 0 si todo va bien y con 1 si algo falla o quedan restos. <Dir> tiene que ser una
# carpeta de %TEMP% de los tests (ReWALL-admin-*) y no puede ser ni contener enlaces.
#
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

param(
    [Parameter(Mandatory = $true)][ValidateSet('Crear', 'Quitar', 'Comprobar')][string]$Action,
    [string]$Dir
)

$ErrorActionPreference = 'Stop'

$Marker = 'ReWALL prueba'
$UserRootKey = 'HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates'

# Lo que tiene sujeto de prueba en un almacen (sin fallar si el almacen no existe).
function Get-TestCertsIn([string]$Store) {
    @(Get-ChildItem $Store -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like "*$Marker*" })
}

# Las claves del registro del almacen Root del usuario cuyo certificado es de prueba. Cada valor
# Blob es una lista de propiedades (id, 1, longitud, datos); la 32 es el certificado.
function Get-TestUserRootKeys {
    $found = @()
    foreach ($key in @(Get-ChildItem $UserRootKey -ErrorAction SilentlyContinue)) {
        $blob = (Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue).Blob
        if ($null -eq $blob) { continue }
        $i = 0
        while ($i -le $blob.Length - 12) {
            $id = [BitConverter]::ToUInt32($blob, $i)
            $len = [BitConverter]::ToUInt32($blob, $i + 8)
            if ($len -gt $blob.Length - $i - 12) { break }
            if ($id -eq 32) {
                $der = New-Object byte[] $len
                [Array]::Copy($blob, $i + 12, $der, 0, $len)
                try {
                    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
                    if ($cert.Subject -like "*$Marker*") { $found += $key }
                }
                catch { }
                break
            }
            $i += 12 + $len
        }
    }
    $found
}

function Get-Leftovers {
    $stores = @('Cert:\CurrentUser\My', 'Cert:\CurrentUser\CA', 'Cert:\CurrentUser\Root',
        'Cert:\CurrentUser\TrustedPublisher', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\CA',
        'Cert:\LocalMachine\My', 'Cert:\LocalMachine\TrustedPublisher')
    $count = 0
    foreach ($store in $stores) { $count += (Get-TestCertsIn $store).Count }
    $count += @(Get-TestUserRootKeys).Count
    $count
}

function Remove-Leftovers {
    foreach ($cert in Get-TestCertsIn 'Cert:\CurrentUser\My') {
        Remove-Item -LiteralPath $cert.PSPath -DeleteKey -ErrorAction SilentlyContinue
    }
    foreach ($store in @('Cert:\CurrentUser\CA', 'Cert:\LocalMachine\Root', 'Cert:\LocalMachine\CA',
            'Cert:\LocalMachine\My', 'Cert:\CurrentUser\TrustedPublisher', 'Cert:\LocalMachine\TrustedPublisher')) {
        foreach ($cert in Get-TestCertsIn $store) {
            Remove-Item -LiteralPath $cert.PSPath -ErrorAction SilentlyContinue
        }
    }
    foreach ($key in Get-TestUserRootKeys) {
        Remove-Item -LiteralPath $key.PSPath -Recurse -ErrorAction SilentlyContinue
    }
}

# <Dir> tiene que ser una carpeta de prueba de %TEMP%, sin enlaces.
function Assert-TestDir([string]$Path) {
    if ([string]::IsNullOrEmpty($Path)) { throw 'falta -Dir' }
    $temp = [IO.Path]::GetFullPath($env:TEMP).TrimEnd('\')
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $parent = Split-Path -Parent $full
    $leaf = Split-Path -Leaf $full
    if ($parent -ne $temp -or $leaf -notlike 'ReWALL-admin-*') { throw "carpeta no permitida: $full" }
    $item = Get-Item -LiteralPath $full -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "no es una carpeta normal: $full"
    }
    $full
}

# Una ruta del manifiesto: dentro de <Dir>, archivo normal y sin enlaces en el camino.
function Assert-TestFile([string]$Root, [string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    if (-not $full.StartsWith($Root + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw "fuera de la carpeta de prueba: $full"
    }
    $current = $full
    while ($current.Length -gt $Root.Length) {
        $item = Get-Item -LiteralPath $current -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "enlace en la ruta: $current" }
        $current = Split-Path -Parent $current
    }
    $full
}

function New-TestCa([string]$Subject, $Signer, [int]$PathLength, [int]$Days) {
    # Uso de firma de codigo (EKU 1.3.6.1.5.5.7.3.3): sin el, New-SelfSignedCertificate pone el
    # de servidor y cliente, y Windows no acepta la cadena para firmar codigo.
    $params = @{
        Type              = 'Custom'
        Subject           = $Subject
        KeyAlgorithm      = 'RSA'
        KeyLength         = 2048
        KeyUsage          = @('CertSign', 'CRLSign', 'DigitalSignature')
        TextExtension     = @("2.5.29.19={critical}{text}ca=1&pathlength=$PathLength",
            '2.5.29.37={text}1.3.6.1.5.5.7.3.3')
        CertStoreLocation = 'Cert:\CurrentUser\My'
        NotAfter          = (Get-Date).AddDays($Days)
        KeyExportPolicy   = 'NonExportable'
    }
    if ($null -ne $Signer) { $params.Signer = $Signer }
    New-SelfSignedCertificate @params
}

function New-TestSigner([string]$Subject, $Signer) {
    $params = @{
        Type              = 'CodeSigningCert'
        Subject           = $Subject
        KeyAlgorithm      = 'RSA'
        KeyLength         = 2048
        CertStoreLocation = 'Cert:\CurrentUser\My'
        NotAfter          = (Get-Date).AddDays(1)
        KeyExportPolicy   = 'NonExportable'
    }
    if ($null -ne $Signer) { $params.Signer = $Signer }
    New-SelfSignedCertificate @params
}

# Un valor Blob del registro con solo el certificado (propiedad 32), como los que escribe Windows.
function New-CertBlob([byte[]]$Der) {
    $stream = New-Object IO.MemoryStream
    $writer = New-Object IO.BinaryWriter($stream)
    $writer.Write([UInt32]32)
    $writer.Write([UInt32]1)
    $writer.Write([UInt32]$Der.Length)
    $writer.Write($Der)
    $writer.Flush()
    $stream.ToArray()
}

function Add-MachineRoot($Cert) {
    $public = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $Cert.RawData)
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
    $store.Open('ReadWrite')
    try { $store.Add($public) } finally { $store.Close() }
}

try {
    switch ($Action) {
        'Comprobar' {
            $n = Get-Leftovers
            Write-Output "CERTIFICADOS DE PRUEBA: $n"
            if ($n -ne 0) { exit 1 }
            exit 0
        }
        'Quitar' {
            $root = Assert-TestDir $Dir
            $list = Join-Path $root 'raices.txt'
            if (Test-Path -LiteralPath $list) {
                foreach ($line in Get-Content -LiteralPath $list) {
                    $parts = $line -split "`t"
                    if ($parts.Count -ne 2 -or $parts[1] -notmatch '^[0-9A-F]{40}$') { continue }
                    if ($parts[0] -eq 'maquina') {
                        Remove-Item -LiteralPath ('Cert:\LocalMachine\Root\' + $parts[1]) -ErrorAction SilentlyContinue
                    }
                    elseif ($parts[0] -eq 'usuario') {
                        Remove-Item -LiteralPath ($UserRootKey + '\' + $parts[1]) -Recurse -ErrorAction SilentlyContinue
                    }
                }
            }
            Remove-Leftovers
            $n = Get-Leftovers
            Write-Output "CERTIFICADOS DE PRUEBA: $n"
            if ($n -ne 0) { exit 1 }
            exit 0
        }
        'Crear' {
            $root = Assert-TestDir $Dir
            # Nada de una ejecucion anterior que se cortara.
            Remove-Leftovers
            $certs = @{}
            $certs.R1 = New-TestCa 'CN=ReWALL prueba raiz 1' $null 2 3
            $certs.I1 = New-TestCa 'CN=ReWALL prueba CA 1' $certs.R1 0 2
            $certs.I2 = New-TestCa 'CN=ReWALL prueba CA 2' $certs.R1 0 2
            $certs.A = New-TestSigner 'CN=ReWALL prueba firmante, O=ReWALL pruebas A, C=ES' $certs.I1
            $certs.A2 = New-TestSigner 'CN=ReWALL prueba firmante, O=ReWALL pruebas A, C=ES' $certs.I2
            $certs.B = New-TestSigner 'CN=ReWALL prueba firmante, O=ReWALL pruebas B, C=ES' $certs.I1
            $certs.R2 = New-TestCa 'CN=ReWALL prueba raiz 2' $null 1 3
            $certs.C = New-TestSigner 'CN=ReWALL prueba firmante, O=ReWALL pruebas A, C=ES' $certs.R2
            $certs.U = New-TestSigner 'CN=ReWALL prueba usuario' $null
            try {
                foreach ($line in Get-Content -LiteralPath (Join-Path $root 'firmar.txt')) {
                    if ($line.Trim() -eq '') { continue }
                    $parts = $line -split "`t"
                    if ($parts.Count -ne 2 -or -not $certs.ContainsKey($parts[0])) { throw "linea no valida: $line" }
                    $file = Assert-TestFile $root $parts[1]
                    $before = (Get-Item -LiteralPath $file).Length
                    $null = Set-AuthenticodeSignature -LiteralPath $file -Certificate $certs[$parts[0]] -HashAlgorithm SHA256 -IncludeChain NotRoot
                    # PowerShell da el estado de la firma de catalogo de las copias de Windows: se
                    # comprueba que el archivo lleva ahora una firma incrustada (crece).
                    if ((Get-Item -LiteralPath $file).Length -le $before) { throw "no se firmo: $file" }
                }
            }
            finally {
                # Sin claves: nadie puede firmar nada mas con ellos.
                foreach ($cert in $certs.Values) {
                    Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -DeleteKey -ErrorAction SilentlyContinue
                }
            }
            $list = Join-Path $root 'raices.txt'
            Set-Content -LiteralPath $list -Value @(
                "maquina`t$($certs.R1.Thumbprint)",
                "maquina`t$($certs.R2.Thumbprint)",
                "usuario`t$($certs.U.Thumbprint)") -Encoding ASCII
            Add-MachineRoot $certs.R1
            Add-MachineRoot $certs.R2
            $key = $UserRootKey + '\' + $certs.U.Thumbprint
            New-Item -Path $key -Force | Out-Null
            New-ItemProperty -LiteralPath $key -Name Blob -PropertyType Binary -Value (New-CertBlob $certs.U.RawData) | Out-Null
            Write-Output 'certificados de prueba creados'
            exit 0
        }
    }
}
catch {
    Write-Output ("ERROR: " + $_.Exception.Message)
    exit 1
}
