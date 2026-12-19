# verify-amwall-fixture.ps1
#
# Comprueba el fixture tests/fixtures/wfp/2026-12-18-amwall/state.xml (ver
# tests/fixtures/README.md):
#   1. Formato: UTF-8 valido sin BOM, sin basura tras la raiz y solo con las secciones de la
#      lista blanca.
#   2. Que no queda ningun dato personal. Por un lado busca los valores reales del entorno
#      (usuario, nombre completo, equipo, SID, IPs y MAC del equipo), que se obtienen al
#      ejecutarlo y nunca se escriben: en texto, en texto con un punto tras cada caracter, y
#      dentro de los blobs <data> como UTF-16LE, UTF-8 o binario. Por otro, aplica reglas
#      genericas al fixture: perfiles de \users\, dominios S-1-5-21 e IPv6 no genericas.
#   3. Que siguen los datos del caso amwall que usan los tests (proveedor, filtros, subcapa).
#   4. Que anonymize-wfp-state.ps1 es determinista: dos ejecuciones dan el mismo archivo, y es
#      el mismo que esta en el repositorio.
#
# Imprime una linea [OK] o [FALLO] por comprobacion, sin escribir nunca los valores reales, y
# devuelve 0 si todo pasa o 1 si algo falla. Su salida se puede copiar al informe.
#
# Uso (desde la raiz del repositorio, como el usuario cuyo estado se capturo):
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\fixtures\tools\verify-amwall-fixture.ps1
#
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

[CmdletBinding()]
param(
    [string]$SourcePath = (Join-Path $env:LOCALAPPDATA 'wfp-backup-2026-12-18\state.xml'),
    [string]$FixturePath = ''
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# $PSScriptRoot no esta disponible en los valores por defecto de param() en PowerShell 5.1.
if (-not $FixturePath) { $FixturePath = Join-Path $PSScriptRoot '..\wfp\2026-12-18-amwall\state.xml' }

# Datos del caso (ver tests/fixtures/README.md y SKILLS.md, "Que habria bastado...").
$AmwallProvider = '{c6d7462a-f26f-4f18-9f35-5ed442a6d98e}'
$AmwallSubLayer = '{af715b16-1777-40d4-a7ca-3ed388fa5201}'
$ExpectedAmwallFilters = 472
$CatchAllName = 'amwall default-catch-all'
$CatchAllId = '90255'
$ExpectedSubLayerWeight = 0xFFFE

$KeepSections = @('timeStamp', 'providers', 'providerContexts', 'subLayers', 'layers')
$GenericProfiles = @('public', 'default', 'default user', 'all users', 'defaultapppool', 'wdagutilityaccount')
$FakeSidDomain = '^1000000000-2000000000-3\d{9}$'

$Latin1 = [Text.Encoding]::GetEncoding(28591)
$Utf16 = [Text.Encoding]::Unicode
$Utf8 = New-Object Text.UTF8Encoding($false)
$Utf8Strict = New-Object Text.UTF8Encoding($false, $true)

$script:Checks = 0
$script:Failures = 0
function Write-Check([bool]$ok, [string]$message) {
    $script:Checks++
    if ($ok) { Write-Host "[OK]    $message" }
    else { $script:Failures++; Write-Host "[FALLO] $message" }
}

function Read-XmlDocument([string]$xml) {
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $reader = [Xml.XmlReader]::Create((New-Object IO.StringReader($xml)), $settings)
    $doc = New-Object Xml.XmlDocument
    try { $doc.Load($reader) } finally { $reader.Close() }
    return $doc
}

function ConvertTo-CiPattern([string]$value, [string]$separator) {
    $parts = foreach ($ch in $value.ToCharArray()) {
        $lo = [char]::ToLowerInvariant($ch)
        $up = [char]::ToUpperInvariant($ch)
        if ($lo -cne $up) { '[' + $lo + $up + ']' } else { [regex]::Escape([string]$ch) }
    }
    return ($parts -join $separator)
}

function ConvertTo-EscapedBytes([byte[]]$bytes) {
    return -join ($bytes | ForEach-Object { '\x{0:x2}' -f $_ })
}

function ConvertTo-BytePattern([string]$value, [Text.Encoding]$encoding) {
    $sb = New-Object Text.StringBuilder
    foreach ($ch in $value.ToCharArray()) {
        $variants = New-Object 'Collections.Generic.List[string]'
        foreach ($v in @([char]::ToLowerInvariant($ch), [char]::ToUpperInvariant($ch))) {
            $escaped = ConvertTo-EscapedBytes $encoding.GetBytes([string]$v)
            if (-not $variants.Contains($escaped)) { $variants.Add($escaped) }
        }
        if ($variants.Count -eq 1) { $null = $sb.Append($variants[0]) }
        else { $null = $sb.Append('(?:' + ($variants -join '|') + ')') }
    }
    return $sb.ToString()
}

# Misma regla que anonymize-wfp-state.ps1 (Test-PersonalIpv6), escrita aparte a proposito.
function Test-PersonalIpv6([byte[]]$b) {
    $zero = $true; $ones = $true
    for ($i = 8; $i -lt 16; $i++) {
        if ($b[$i] -ne 0) { $zero = $false }
        if ($b[$i] -ne 255) { $ones = $false }
    }
    $trivial = $zero -or $ones
    if (($b[0] -band 0xE0) -eq 0x20) {
        if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0D -and $b[3] -eq 0xB8) { return $false }
        for ($i = 4; $i -lt 8; $i++) { if ($b[$i] -ne 0) { return $true } }
        return (-not $trivial)
    }
    if (($b[0] -band 0xFE) -eq 0xFC) {
        for ($i = 1; $i -lt 8; $i++) { if ($b[$i] -ne 0) { return $true } }
        return (-not $trivial)
    }
    if ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) { return (-not $trivial) }
    return $false
}

# --- Identidad ----------------------------------------------------------------------------------

$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($userSid -notmatch '^S-1-5-21-(\d+)-(\d+)-(\d+)-\d+$') {
    Write-Check $false 'se ejecuta como el usuario interactivo (hace falta para conocer sus datos reales)'
    exit 1
}
$sidSub = @($Matches[1], $Matches[2], $Matches[3])

# --- 1. Formato ---------------------------------------------------------------------------------

$fixtureFull = (Resolve-Path -LiteralPath $FixturePath).ProviderPath
$bytes = [IO.File]::ReadAllBytes($fixtureFull)
Write-Host ('Fixture: tests\fixtures\wfp\2026-12-18-amwall\state.xml ({0} bytes)' -f $bytes.Length)
$hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
Write-Check (-not $hasBom) 'sin BOM'
$text = $null
try { $text = $Utf8Strict.GetString($bytes); Write-Check $true 'UTF-8 valido' }
catch { Write-Check $false 'UTF-8 valido'; exit 1 }
Write-Check ($text.EndsWith("</wfpstate>`r`n")) 'termina en </wfpstate> (sin basura tras la raiz)'

$doc = Read-XmlDocument $text
$root = $doc.DocumentElement
$sections = @($root.ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element } | ForEach-Object { $_.Name })
$extra = @($sections | Where-Object { $KeepSections -cnotcontains $_ })
Write-Check ($extra.Count -eq 0) ('solo secciones de la lista blanca: {0}' -f ($sections -join ', '))

# Blobs <data>: bytes vistos como Latin-1, y su texto UTF-16LE (alineado y desplazado un byte).
$blobs = New-Object 'Collections.Generic.List[string]'
$blobText = New-Object 'Collections.Generic.List[string]'
foreach ($m in [regex]::Matches($text, '<data>((?:[0-9A-Fa-f]{2})+)</data>')) {
    $b = [Runtime.Remoting.Metadata.W3cXsd2001.SoapHexBinary]::Parse($m.Groups[1].Value).Value
    $blobs.Add($Latin1.GetString($b))
    $blobText.Add($Utf16.GetString($b))
    if ($b.Length -gt 2) { $blobText.Add($Utf16.GetString($b, 1, $b.Length - 1)) }
}
$allBin = $blobs -join "`n"
$allBlobText = $blobText -join "`n"
Write-Host ('Blobs <data> examinados: {0}' -f $blobs.Count)

# --- 2a. Valores reales del entorno -------------------------------------------------------------

# Cuenta apariciones de un valor en todas sus formas. Sin limites de palabra: cualquier
# aparicion cuenta, aunque vaya pegada a otra letra.
function Get-Occurrences([string]$value, [string]$guardBefore, [string]$guardAfter) {
    $n = 0
    $n += [regex]::Matches($text, $guardBefore + (ConvertTo-CiPattern $value '') + $guardAfter).Count
    if ($value.Length -gt 1) { $n += [regex]::Matches($text, (ConvertTo-CiPattern $value '\.')).Count }
    $n += [regex]::Matches($allBin, (ConvertTo-BytePattern $value $Utf16)).Count
    $n += [regex]::Matches($allBin, $guardBefore + (ConvertTo-BytePattern $value $Utf8) + $guardAfter).Count
    return $n
}

$fullName = $null
try { $fullName = (Get-LocalUser -SID $userSid -ErrorAction Stop).FullName } catch { $fullName = $null }

$userValues = @($env:USERNAME, [Environment]::UserName, (Split-Path -Leaf $env:USERPROFILE), $fullName) |
    Where-Object { $_ -and $_.Length -ge 3 } | Sort-Object -Unique
$computerValues = @($env:COMPUTERNAME, [Net.Dns]::GetHostName()) | Where-Object { $_ } | Sort-Object -Unique
$sidDomain = 'S-1-5-21-' + ($sidSub -join '-')

$found = 0
foreach ($v in $userValues) { $found += Get-Occurrences $v '' '' }
Write-Check ($found -eq 0) ('usuario del entorno ausente ({0} valor(es): nombre de usuario, carpeta del perfil y nombre completo si lo hay): {1} aparicion(es)' -f @($userValues).Count, $found)

$found = 0
foreach ($v in $computerValues) { $found += Get-Occurrences $v '' '' }
Write-Check ($found -eq 0) ('equipo del entorno ausente ({0} valor(es): NetBIOS y DNS): {1} aparicion(es)' -f @($computerValues).Count, $found)

$found = Get-Occurrences $sidDomain '' '(?![0-9])'
foreach ($p in $sidSub) { $found += Get-Occurrences $p '(?<![0-9])' '(?![0-9])' }
$binDomain = [byte[]]@()
foreach ($p in $sidSub) { $binDomain += [BitConverter]::GetBytes([uint32]$p) }
$found += [regex]::Matches($allBin, (ConvertTo-EscapedBytes $binDomain)).Count
Write-Check ($found -eq 0) ('SID del usuario ausente (dominio y sus tres numeros, en texto, UTF-16LE, UTF-8 y binario): {0} aparicion(es)' -f $found)

# Red: IPs y MAC actuales del equipo.
$ipFound = 0; $ipCount = 0; $prefixCount = 0
foreach ($a in @(Get-NetIPAddress -ErrorAction SilentlyContinue)) {
    $ipText = ($a.IPAddress -replace '%.*$', '')
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($ipText, [ref]$ip)) { continue }
    if ([Net.IPAddress]::IsLoopback($ip)) { continue }
    $ipCount++
    $ab = $ip.GetAddressBytes()
    if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
        $ipFound += [regex]::Matches($text, '(?<![0-9.])' + [regex]::Escape($ip.ToString()) + '(?![0-9])').Count
        continue
    }
    $ipFound += [regex]::Matches($text, '(?<![0-9A-Fa-f:])' + (ConvertTo-CiPattern $ip.ToString() '') + '(?![0-9A-Fa-f:])').Count
    $ipFound += [regex]::Matches($allBin, (ConvertTo-EscapedBytes $ab)).Count
    if (Test-PersonalIpv6 $ab) {
        $isLinkLocal = $ab[0] -eq 0xFE -and ($ab[1] -band 0xC0) -eq 0x80
        if (-not $isLinkLocal) {
            $prefixCount++
            $groups = for ($i = 0; $i -lt 8; $i += 2) { '{0:x}' -f ([int]$ab[$i] * 256 + $ab[$i + 1]) }
            $ipFound += [regex]::Matches($text, '(?<![0-9A-Fa-f:])' + (ConvertTo-CiPattern ($groups -join ':') '') + '(?![0-9A-Fa-f])').Count
            $ipFound += [regex]::Matches($allBin, (ConvertTo-EscapedBytes ([byte[]]$ab[0..7]))).Count
        }
    }
}
Write-Check ($ipFound -eq 0) ('IPs actuales del equipo ausentes ({0} direccion(es), {1} prefijo(s) IPv6 /64 global(es)): {2} aparicion(es)' -f $ipCount, $prefixCount, $ipFound)

$macFound = 0; $macCount = 0
foreach ($ad in @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue)) {
    $mac = [string]$ad.MacAddress
    if ($mac -notmatch '^[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}$' -or $mac -match '^(00[-:]){5}00$') { continue }
    $macCount++
    $hex = $mac -replace '[-:]', ''
    foreach ($form in @(($mac -replace ':', '-'), ($mac -replace '-', ':'), $hex)) {
        $macFound += [regex]::Matches($text, (ConvertTo-CiPattern $form '')).Count
    }
    $macBytes = [byte[]]@(for ($i = 0; $i -lt 12; $i += 2) { [Convert]::ToByte($hex.Substring($i, 2), 16) })
    $macFound += [regex]::Matches($allBin, (ConvertTo-EscapedBytes $macBytes)).Count
}
Write-Check ($macFound -eq 0) ('MAC de los adaptadores ausentes ({0} adaptador(es)): {1} aparicion(es)' -f $macCount, $macFound)

# --- 2b. Reglas genericas sobre el fixture ------------------------------------------------------

# Texto con puntos -> texto normal (solo para buscar; estropea lo demas, da igual).
$undotted = [regex]::Replace($text, '(?<=[^.\r\n])\.', '')
$scan = $text + "`n" + $undotted + "`n" + $allBlobText

$profiles = @([regex]::Matches($scan, '(?i)\\users\\([^\\/:*?"<>|\r\n\x00]+)\\') | ForEach-Object { $_.Groups[1].Value })
$badProfiles = @($profiles | Where-Object { $_ -notmatch '^usuario\d*$' -and $GenericProfiles -notcontains $_ })
$okProfiles = @($profiles | Where-Object { $_ -match '^usuario\d*$' } | Sort-Object -Unique)
Write-Check ($badProfiles.Count -eq 0) ('rutas \users\<nombre>\: {0} encontradas, perfiles: {1}; con otro nombre: {2}' -f $profiles.Count, ($okProfiles -join ', '), $badProfiles.Count)

$domains = @([regex]::Matches($scan, '(?i)S-1-5-21-(\d+)-(\d+)-(\d+)') | ForEach-Object { '{0}-{1}-{2}' -f $_.Groups[1].Value, $_.Groups[2].Value, $_.Groups[3].Value })
foreach ($m in [regex]::Matches($allBin, '\x01[\x04-\x0f]\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00([\s\S]{4})([\s\S]{4})([\s\S]{4})')) {
    $domains += ((1..3 | ForEach-Object { [BitConverter]::ToUInt32($Latin1.GetBytes($m.Groups[$_].Value), 0) }) -join '-')
}
$badDomains = @($domains | Where-Object { $_ -notmatch $FakeSidDomain -and $_ -ne '0-0-0' })
Write-Check ($badDomains.Count -eq 0) ('SID S-1-5-21: {0} encontrados, todos del dominio inventado: {1}' -f $domains.Count, ($badDomains.Count -eq 0))

$v6Total = 0; $v6Bad = 0
foreach ($m in [regex]::Matches($text, '>([0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*)<')) {
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($m.Groups[1].Value, [ref]$ip)) { continue }
    if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6) { continue }
    $v6Total++
    if (Test-PersonalIpv6 $ip.GetAddressBytes()) { $v6Bad++ }
}
Write-Check ($v6Bad -eq 0) ('IPv6 en el texto: {0} valores, no genericos: {1}' -f $v6Total, $v6Bad)

# --- 3. Datos del caso amwall -------------------------------------------------------------------

$filters = $root.SelectNodes('layers/item/filters/item')
$amwall = $root.SelectNodes("layers/item/filters/item[providerKey='$AmwallProvider']").Count
Write-Check ($amwall -eq $ExpectedAmwallFilters) ('filtros con el proveedor de amwall {0}: {1} (se esperan {2})' -f $AmwallProvider, $amwall, $ExpectedAmwallFilters)

$catchAll = @($root.SelectNodes("layers/item/filters/item[displayData/name='$CatchAllName' and filterId='$CatchAllId']"))
$catchAllDesc = if ($catchAll.Count -eq 1) {
    '{0}, {1}' -f $catchAll[0].SelectSingleNode('layerKey').InnerText, $catchAll[0].SelectSingleNode('action/type').InnerText
} else { 'no encontrado' }
Write-Check ($catchAll.Count -eq 1) ("filtro '{0}' con filterId {1}: {2}" -f $CatchAllName, $CatchAllId, $catchAllDesc)

$weightNode = $root.SelectSingleNode("subLayers/item[subLayerKey='$AmwallSubLayer']/weight")
$weight = if ($null -ne $weightNode) { [int]$weightNode.InnerText } else { -1 }
Write-Check ($weight -eq $ExpectedSubLayerWeight) ('subcapa {0}: peso {1} (0x{2:X4}; se espera 0x{3:X4})' -f $AmwallSubLayer, $weight, $weight, $ExpectedSubLayerWeight)

$names = @($filters | ForEach-Object { $_.SelectSingleNode('displayData/name').InnerText })
$curl = @($names | Where-Object { $_ -ieq 'Allow curl.exe' }).Count
$java = @($names | Where-Object { $_ -ieq 'Allow java.exe' }).Count
Write-Check ($curl -ge 1) ("filtros 'Allow curl.exe': {0} (al menos 1)" -f $curl)
Write-Check ($java -eq 0) ("filtros 'Allow java.exe': {0} (ninguno)" -f $java)

# Mismos recuentos que la copia original.
$source = [IO.File]::ReadAllText($SourcePath)
$cut = $source.IndexOf('</wfpstate>', [StringComparison]::Ordinal)
$srcRoot = (Read-XmlDocument ($source.Substring(0, $cut + '</wfpstate>'.Length))).DocumentElement
$pairs = foreach ($xp in @('providers/item', 'providerContexts/item', 'subLayers/item', 'layers/item', 'layers/item/filters/item', 'layers/item/callouts/item')) {
    [pscustomobject]@{ Path = $xp; Source = $srcRoot.SelectNodes($xp).Count; Fixture = $root.SelectNodes($xp).Count }
}
$diff = @($pairs | Where-Object { $_.Source -ne $_.Fixture })
Write-Check ($diff.Count -eq 0) ('mismos recuentos que la copia original: {0}' -f (($pairs | ForEach-Object { '{0}={1}' -f ($_.Path -replace '/item', '' -replace '/', '.'), $_.Fixture }) -join ', '))

# --- 4. Determinismo ----------------------------------------------------------------------------

$anonymizer = Join-Path $PSScriptRoot 'anonymize-wfp-state.ps1'
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rewall-fixture-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tmp
try {
    $hashes = foreach ($run in 1..2) {
        $out = Join-Path $tmp "run$run.xml"
        $eap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $null = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $anonymizer -InputPath $SourcePath -OutputPath $out 2>&1
        $code = $LASTEXITCODE
        $ErrorActionPreference = $eap
        if ($code -ne 0 -or -not (Test-Path -LiteralPath $out)) { 'error' } else { (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash }
    }
}
finally { Remove-Item -LiteralPath $tmp -Recurse -Force }
$fixtureHash = (Get-FileHash -LiteralPath $fixtureFull -Algorithm SHA256).Hash
Write-Check ($hashes[0] -ne 'error' -and $hashes[0] -eq $hashes[1]) ('dos ejecuciones del anonimizador dan el mismo archivo: {0} / {1}' -f $hashes[0], $hashes[1])
Write-Check ($hashes[0] -eq $fixtureHash) ('el fixture del repositorio es el que genera el script: SHA256 {0}' -f $fixtureHash)

Write-Host ''
if ($script:Failures -eq 0) {
    Write-Host ('RESULTADO: OK ({0} comprobaciones)' -f $script:Checks)
    exit 0
}
Write-Host ('RESULTADO: FALLO ({0} de {1} comprobaciones)' -f $script:Failures, $script:Checks)
exit 1
