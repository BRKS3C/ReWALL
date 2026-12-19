# anonymize-wfp-state.ps1
#
# Anonimiza una copia de `netsh wfp show state` para guardarla como fixture de los tests (ver
# tests/fixtures/README.md). Este script no contiene ningun dato personal: los valores reales se
# obtienen al ejecutarlo (usuario, equipo y SID del usuario actual) o se detectan en el propio
# XML por regla (perfiles en rutas \users\<nombre>\, dominios S-1-5-21 y direcciones IPv6 que
# no son genericas).
#
# Que hace, en orden:
#   1. Lee el XML (UTF-8 o UTF-16 con BOM) y recorta la basura que netsh deja despues del cierre
#      de la raiz.
#   2. Conserva solo las secciones de primer nivel que usa el diagnostico (lista blanca
#      $KeepSections) y quita las demas (sessions, aleConnectedEndpoints, estadisticas...). Las
#      localiza con XmlReader, sin depender de la sangria ni de numeros de linea, y comprueba
#      despues que el XML sigue siendo valido y con los mismos recuentos.
#   3. Sustituye cada dato personal por un valor inventado y fijo, sin distinguir mayusculas, en
#      todas las formas en que netsh lo escribe:
#        - texto normal:                         \users\<nombre>\...
#        - texto con un punto detras de cada byte (asString de blobs que netsh no decodifica):
#                                                \.u.s.e.r.s.\.<n.o.m.b.r.e>.\.
#        - hexadecimal en <data>, como UTF-16LE o UTF-8; el dominio del SID, tambien en binario.
#      Valores inventados:
#        usuario -> usuario, usuario2, ...     (por orden alfabetico del nombre real)
#        equipo  -> EQUIPO
#        SID     -> S-1-5-21-1000000000-2000000000-3000000000-<RID>, conservando el RID (otros
#                   dominios, si los hubiera: ...-3000000001, ...-3000000002, ...)
#        IPv6    -> prefijo /64 global o ULA -> 2001:db8:1:<n>::/64 (rango de documentacion);
#                   identificador de interfaz no trivial -> ::<n>
#      Las IPv4 no se tocan: en las secciones conservadas solo hay rangos genericos o reservados
#      (192.168.1.0/24, 10.0.0.0/8...) e IPs publicas de Microsoft de la lista anti-telemetria
#      de amwall (filtros spy_<ip>). verify-amwall-fixture.ps1 comprueba que no aparece ninguna
#      IP ni MAC del equipo.
#   4. Comprueba que la estructura XML no ha cambiado y que no queda ningun valor real en texto.
#   5. Escribe UTF-8 sin BOM, conservando los finales de linea de netsh.
#
# Para la misma entrada, el resultado es siempre el mismo (sin fechas ni orden aleatorio).
#
# Uso (desde la raiz del repositorio, como el usuario cuyo estado se capturo, no como SYSTEM):
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\fixtures\tools\anonymize-wfp-state.ps1 `
#       -InputPath "$env:LOCALAPPDATA\wfp-backup-2026-12-18\state.xml" `
#       -OutputPath tests\fixtures\wfp\2026-12-18-amwall\state.xml
#
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InputPath,
    [Parameter(Mandatory = $true)][string]$OutputPath
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Secciones de primer nivel que se conservan: las que usa el diagnostico.
$KeepSections = @('timeStamp', 'providers', 'providerContexts', 'subLayers', 'layers')
# Carpetas de \users\ que no son de ninguna persona.
$GenericProfiles = @('public', 'default', 'default user', 'all users', 'defaultapppool', 'wdagutilityaccount')

$FakeUser = 'usuario'
$FakeComputer = 'EQUIPO'
$FakeSidPrefix = 'S-1-5-21-1000000000-2000000000-'
$FakeSidLast = [uint32]3000000000

$Latin1 = [Text.Encoding]::GetEncoding(28591)   # 1 byte <-> 1 caracter, para buscar en binario
$Utf16 = [Text.Encoding]::Unicode
$Utf8 = New-Object Text.UTF8Encoding($false)
$WordClass = '[A-Za-z0-9_]'

# --- Utilidades -------------------------------------------------------------------------------

function Get-FullPath([string]$path) {
    return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)
}

function New-XmlReader([string]$xml) {
    $settings = New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    return [Xml.XmlReader]::Create((New-Object IO.StringReader($xml)), $settings)
}

function Read-XmlDocument([string]$xml) {
    $doc = New-Object Xml.XmlDocument
    $doc.XmlResolver = $null
    $reader = New-XmlReader $xml
    try { $doc.Load($reader) } finally { $reader.Close() }
    return $doc
}

function Get-Counts([Xml.XmlDocument]$doc) {
    $root = $doc.DocumentElement
    return [ordered]@{
        providers        = $root.SelectNodes('providers/item').Count
        providerContexts = $root.SelectNodes('providerContexts/item').Count
        subLayers        = $root.SelectNodes('subLayers/item').Count
        layers           = $root.SelectNodes('layers/item').Count
        filters          = $root.SelectNodes('layers/item/filters/item').Count
        callouts         = $root.SelectNodes('layers/item/callouts/item').Count
        elements         = $doc.SelectNodes('//*').Count
    }
}

function ConvertFrom-Hex([string]$hex) {
    return [Runtime.Remoting.Metadata.W3cXsd2001.SoapHexBinary]::Parse($hex).Value
}

function ConvertTo-Hex([byte[]]$bytes, [bool]$lower) {
    $hex = ([Runtime.Remoting.Metadata.W3cXsd2001.SoapHexBinary]::new($bytes)).ToString()
    if ($lower) { return $hex.ToLowerInvariant() }
    return $hex
}

function ConvertTo-EscapedBytes([byte[]]$bytes) {
    return -join ($bytes | ForEach-Object { '\x{0:x2}' -f $_ })
}

# Patron de texto que no distingue mayusculas, con $separator entre caracteres.
function ConvertTo-CiPattern([string]$value, [string]$separator) {
    $parts = foreach ($ch in $value.ToCharArray()) {
        $lo = [char]::ToLowerInvariant($ch)
        $up = [char]::ToUpperInvariant($ch)
        if ($lo -cne $up) { '[' + $lo + $up + ']' } else { [regex]::Escape([string]$ch) }
    }
    return ($parts -join $separator)
}

# Patron sobre bytes (vistos como Latin-1) del texto codificado con $encoding, sin distinguir
# mayusculas.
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

$TextRules = New-Object 'Collections.Generic.List[object]'
$ByteRules = New-Object 'Collections.Generic.List[object]'

function Add-Rule($list, [string]$pattern, [string]$replacement) {
    $list.Add([pscustomobject]@{
        Pattern     = $pattern
        Regex       = New-Object Text.RegularExpressions.Regex($pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant)
        Replacement = $replacement
    })
}

# Reglas para un valor literal en sus cuatro formas. $isWord: no sustituir si va pegado a otra
# letra o cifra (protege nombres de campo como ALE_USER_ID); si no, solo se exige que no siga
# otra cifra (dominios de SID).
function Add-LiteralRules([string]$real, [string]$fake, [bool]$isWord) {
    $c = if ($isWord) { $WordClass } else { '[0-9]' }
    $before = if ($isWord) { "(?<!$c)" } else { '' }
    $dotBefore = if ($isWord) { "(?<!$c\.)" } else { '' }
    $u16Before = if ($isWord) { "(?<!$c\x00)" } else { '' }
    $safeFake = $fake.Replace('$', '$$')
    Add-Rule $TextRules ($before + (ConvertTo-CiPattern $real '') + "(?!$c)") $safeFake
    Add-Rule $TextRules ($dotBefore + (ConvertTo-CiPattern $real '\.') + "(?!\.$c)") (($safeFake.ToCharArray()) -join '.')
    Add-Rule $ByteRules ($u16Before + (ConvertTo-BytePattern $real $Utf16) + "(?!$c\x00)") $Latin1.GetString($Utf16.GetBytes($fake)).Replace('$', '$$')
    Add-Rule $ByteRules ($before + (ConvertTo-BytePattern $real $Utf8) + "(?!$c)") $Latin1.GetString($Utf8.GetBytes($fake)).Replace('$', '$$')
}

# --- IPv6 -------------------------------------------------------------------------------------

function Get-Ipv6Bytes([string]$s) {
    if ($s.IndexOf(':') -lt 0 -or $s -notmatch '^[0-9A-Fa-f:.]+$') { return $null }
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($s, [ref]$ip)) { return $null }
    if ($ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6) { return $null }
    return , $ip.GetAddressBytes()
}

function Test-TrivialIid([byte[]]$b) {
    $zero = $true; $ones = $true
    for ($i = 8; $i -lt 16; $i++) {
        if ($b[$i] -ne 0) { $zero = $false }
        if ($b[$i] -ne 255) { $ones = $false }
    }
    return ($zero -or $ones)
}

function Test-LinkLocal([byte[]]$b) { return ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) }

# Personal: global (2000::/3, salvo 2001:db8::/32) o ULA (fc00::/7) con bits de sitio o de
# subred (32-63, o 8-63 en ULA), o cualquier global, ULA o de enlace (fe80::/10) con un
# identificador de interfaz que no sea todo ceros ni todo unos (los limites de un rango).
# Los bloques de 32 bits o menos (2001::/32, 2002::/16, fc00::/7...) son genericos.
function Test-PersonalIpv6([byte[]]$b) {
    $trivial = Test-TrivialIid $b
    if (($b[0] -band 0xE0) -eq 0x20) {
        if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0D -and $b[3] -eq 0xB8) { return $false }
        for ($i = 4; $i -lt 8; $i++) { if ($b[$i] -ne 0) { return $true } }
        return (-not $trivial)
    }
    if (($b[0] -band 0xFE) -eq 0xFC) {
        for ($i = 1; $i -lt 8; $i++) { if ($b[$i] -ne 0) { return $true } }
        return (-not $trivial)
    }
    if (Test-LinkLocal $b) { return (-not $trivial) }
    return $false
}

function Get-HexKey([byte[]]$b, [int]$offset) { return [BitConverter]::ToString($b, $offset, 8) }

function ConvertTo-PrefixText([byte[]]$b) {
    $groups = for ($i = 0; $i -lt 8; $i += 2) { '{0:x}' -f ([int]$b[$i] * 256 + $b[$i + 1]) }
    return ($groups -join ':')
}

function Get-FakeIpv6([byte[]]$b) {
    $n = [byte[]]$b.Clone()
    $pk = Get-HexKey $b 0
    $ik = Get-HexKey $b 8
    if ($PrefixMap.ContainsKey($pk)) { [Array]::Copy($PrefixMap[$pk], 0, $n, 0, 8) }
    if ($IidMap.ContainsKey($ik)) { [Array]::Copy($IidMap[$ik], 0, $n, 8, 8) }
    return (New-Object Net.IPAddress(, $n)).ToString()
}

# --- 0. Entrada y comprobaciones previas ------------------------------------------------------

$inFull = Get-FullPath $InputPath
$outFull = Get-FullPath $OutputPath
if (-not (Test-Path -LiteralPath $inFull -PathType Leaf)) { throw 'No existe el archivo de entrada.' }
if ([string]::Equals($inFull, $outFull, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'La salida no puede ser el mismo archivo que la entrada.'
}

$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($userSid -notmatch '^S-1-5-21-(\d+)-(\d+)-(\d+)-\d+$') {
    throw 'Hay que ejecutarlo como el usuario interactivo (no como SYSTEM ni otra cuenta de servicio): sus datos reales se leen del entorno.'
}
$userSidDomain = '{0}-{1}-{2}' -f $Matches[1], $Matches[2], $Matches[3]

$text = [IO.File]::ReadAllText($inFull)   # detecta el BOM (UTF-8 o UTF-16) y lo quita
$nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }

# --- 1. Recortar la basura despues del cierre de la raiz --------------------------------------

$rootMatch = [regex]::Match($text, '<([A-Za-z_][\w.-]*)[\s/>]')
if (-not $rootMatch.Success) { throw 'No se encuentra el elemento raiz.' }
$rootName = $rootMatch.Groups[1].Value
$closeTag = '</' + $rootName + '>'
$closeAt = $text.IndexOf($closeTag, $rootMatch.Index, [StringComparison]::Ordinal)
if ($closeAt -lt 0) { throw "No se encuentra el cierre $closeTag." }
$garbage = $text.Length - ($closeAt + $closeTag.Length)
$text = $text.Substring(0, $closeAt + $closeTag.Length) + $nl
$originalCounts = Get-Counts (Read-XmlDocument $text)

# --- 2. Quitar las secciones de primer nivel que no usa el diagnostico ------------------------

function Get-LineStarts([string]$s) {
    $starts = New-Object 'Collections.Generic.List[int]'
    $starts.Add(0)
    $i = $s.IndexOf("`n")
    while ($i -ge 0) { $starts.Add($i + 1); $i = $s.IndexOf("`n", $i + 1) }
    return , $starts
}

# Devuelve nombre, inicio y fin (exclusivo) de cada elemento hijo de la raiz.
function Get-TopSections([string]$xml) {
    $lineStarts = Get-LineStarts $xml
    $list = New-Object 'Collections.Generic.List[object]'
    $reader = New-XmlReader $xml
    $info = [Xml.IXmlLineInfo]$reader
    try {
        $null = $reader.MoveToContent()
        $null = $reader.Read()
        while (-not $reader.EOF -and $reader.Depth -ge 1) {
            if ($reader.NodeType -ne [Xml.XmlNodeType]::Element) { $null = $reader.Read(); continue }
            $name = $reader.Name
            $empty = $reader.IsEmptyElement
            # LinePosition apunta al nombre; el '<' esta justo antes.
            $start = $lineStarts[$info.LineNumber - 1] + $info.LinePosition - 2
            if ([string]::CompareOrdinal($xml, $start, '<' + $name, 0, $name.Length + 1) -ne 0) {
                throw "No se pudo situar el inicio de la seccion $name."
            }
            $reader.Skip()
            # El elemento termina en el ultimo '>' antes del nodo siguiente.
            $next = $lineStarts[$info.LineNumber - 1] + $info.LinePosition - 1
            $end = $xml.LastIndexOf('>', $next - 1) + 1
            $closing = if ($empty) { '/>' } else { '</' + $name + '>' }
            if ($end -le $start -or [string]::CompareOrdinal($xml, $end - $closing.Length, $closing, 0, $closing.Length) -ne 0) {
                throw "No se pudo situar el final de la seccion $name."
            }
            $list.Add([pscustomobject]@{ Name = $name; Start = $start; End = $end })
        }
    }
    finally { $reader.Close() }
    return , $list
}

$sections = Get-TopSections $text
$removed = New-Object 'Collections.Generic.List[string]'
$sb = New-Object Text.StringBuilder
$cursor = 0
foreach ($s in $sections) {
    if ($KeepSections -ccontains $s.Name) { continue }
    $from = $s.Start
    while ($from -gt $cursor -and " `t`r`n".IndexOf($text[$from - 1]) -ge 0) { $from-- }
    $null = $sb.Append($text, $cursor, $from - $cursor)
    $cursor = $s.End
    $removed.Add($s.Name)
}
$null = $sb.Append($text, $cursor, $text.Length - $cursor)
$text = $sb.ToString()

$filteredDoc = Read-XmlDocument $text
$keptNames = @($filteredDoc.DocumentElement.ChildNodes | Where-Object { $_.NodeType -eq [Xml.XmlNodeType]::Element } | ForEach-Object { $_.Name })
foreach ($n in $keptNames) {
    if ($KeepSections -cnotcontains $n) { throw "Queda una seccion que no esta en la lista blanca: $n." }
}
$filteredCounts = Get-Counts $filteredDoc
foreach ($key in @('providers', 'providerContexts', 'subLayers', 'layers', 'filters', 'callouts')) {
    if ($filteredCounts[$key] -ne $originalCounts[$key]) { throw "Al quitar secciones ha cambiado el recuento de $key." }
}

# --- 3. Descubrir los datos personales --------------------------------------------------------

# Nodos de texto y blobs hexadecimales de <data>. Solo se toca su contenido, nunca las etiquetas.
$NodeRegex = New-Object Text.RegularExpressions.Regex('(?<=<data>)(?<hex>(?:[0-9A-Fa-f]{2})+)(?=</data>)|(?<=>)(?<txt>[^<]*[^<\s][^<]*)(?=<)')

$textViews = New-Object 'Collections.Generic.List[string]'   # texto y blobs decodificados
$binViews = New-Object 'Collections.Generic.List[string]'    # blobs como Latin-1
$txtValues = New-Object 'Collections.Generic.List[string]'
foreach ($m in $NodeRegex.Matches($text)) {
    if ($m.Groups['hex'].Success) {
        $bytes = ConvertFrom-Hex $m.Groups['hex'].Value
        $textViews.Add($Utf16.GetString($bytes))
        if ($bytes.Length -gt 2) { $textViews.Add($Utf16.GetString($bytes, 1, $bytes.Length - 1)) }
        $binViews.Add($Latin1.GetString($bytes))
    }
    else {
        $textViews.Add($m.Groups['txt'].Value)
        $txtValues.Add($m.Groups['txt'].Value)
    }
}
$allText = $textViews -join "`n"
$allBin = $binViews -join "`n"
# Las vistas Latin-1 tambien sirven para buscar texto en UTF-8 o ASCII dentro de los blobs.
$allSearch = $allText + "`n" + $allBin

function Test-Present([string]$value) {
    return ($value.Length -gt 0 -and $allSearch.IndexOf($value, [StringComparison]::OrdinalIgnoreCase) -ge 0)
}

# Nombres de usuario: los del entorno y cualquier carpeta de \users\ que no sea generica.
$nameSet = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($m in [regex]::Matches($allText, '(?i)\\users\\([^\\/:*?"<>|\r\n\x00]+)\\')) {
    $n = $m.Groups[1].Value
    if ($GenericProfiles -notcontains $n) { $null = $nameSet.Add($n) }
}
foreach ($n in @($env:USERNAME, [Environment]::UserName, (Split-Path -Leaf $env:USERPROFILE))) {
    if ($n -and (Test-Present $n)) { $null = $nameSet.Add($n) }
}
$names = @($nameSet | Sort-Object { $_.ToLowerInvariant() } -CaseSensitive)

# Nombres del equipo: solo del entorno (NetBIOS y DNS).
$computerSet = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($c in @($env:COMPUTERNAME, [Net.Dns]::GetHostName())) { if ($c) { $null = $computerSet.Add($c) } }

# Dominios de SID S-1-5-21-a-b-c, en texto y en binario.
$domainSet = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($m in [regex]::Matches($allText, '(?i)S-1-5-21-(\d{1,10})-(\d{1,10})-(\d{1,10})(?!\d)')) {
    $null = $domainSet.Add(('{0}-{1}-{2}' -f [uint64]$m.Groups[1].Value, [uint64]$m.Groups[2].Value, [uint64]$m.Groups[3].Value))
}
$binSidRegex = '\x01[\x04-\x0f]\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00([\s\S]{4})([\s\S]{4})([\s\S]{4})'
foreach ($m in [regex]::Matches($allBin, $binSidRegex)) {
    $parts = foreach ($g in 1..3) { [BitConverter]::ToUInt32($Latin1.GetBytes($m.Groups[$g].Value), 0) }
    $null = $domainSet.Add(($parts -join '-'))
}
if (Test-Present ('S-1-5-21-' + $userSidDomain)) { $null = $domainSet.Add($userSidDomain) }
$null = $domainSet.Remove('0-0-0')   # S-1-5-21-0-0-0-49x: SID conocidos, no son de nadie
$domains = @($domainSet | Sort-Object -CaseSensitive)

# Direcciones IPv6 que no son genericas.
$prefixKeys = New-Object 'Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal)
$iidKeys = New-Object 'Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal)
$prefixBytes = @{}
$iidBytes = @{}
foreach ($t in $txtValues) {
    $b = Get-Ipv6Bytes $t.Trim()
    if ($null -eq $b -or -not (Test-PersonalIpv6 $b)) { continue }
    if (-not (Test-LinkLocal $b)) {
        $k = Get-HexKey $b 0
        $null = $prefixKeys.Add($k); $prefixBytes[$k] = $b[0..7]
    }
    if (-not (Test-TrivialIid $b)) {
        $k = Get-HexKey $b 8
        $null = $iidKeys.Add($k); $iidBytes[$k] = $b[8..15]
    }
}
if ($prefixKeys.Count -gt 255 -or $iidKeys.Count -gt 255) { throw 'Demasiadas direcciones IPv6 distintas.' }

# --- Reglas de sustitucion --------------------------------------------------------------------

$literals = New-Object 'Collections.Generic.List[object]'
for ($i = 0; $i -lt $names.Count; $i++) {
    $fake = if ($i -eq 0) { $FakeUser } else { $FakeUser + ($i + 1) }
    $literals.Add([pscustomobject]@{ Real = $names[$i]; Fake = $fake; IsWord = $true })
}
foreach ($c in $computerSet) { $literals.Add([pscustomobject]@{ Real = $c; Fake = $FakeComputer; IsWord = $true }) }
for ($i = 0; $i -lt $domains.Count; $i++) {
    $literals.Add([pscustomobject]@{ Real = 'S-1-5-21-' + $domains[$i]; Fake = $FakeSidPrefix + ($FakeSidLast + $i); IsWord = $false })
}
# Primero los mas largos, por si uno contiene a otro (equipo que incluye el usuario).
foreach ($l in @($literals | Sort-Object { $_.Real.Length } -Descending)) { Add-LiteralRules $l.Real $l.Fake $l.IsWord }

# Dominio del SID en binario (subautoridades en little-endian tras la cabecera S-1-5-21).
for ($i = 0; $i -lt $domains.Count; $i++) {
    $real = [byte[]]@(); $fake = [byte[]]@()
    foreach ($p in $domains[$i].Split('-')) { $real += [BitConverter]::GetBytes([uint32]$p) }
    foreach ($p in @(1000000000, 2000000000, ($FakeSidLast + $i))) { $fake += [BitConverter]::GetBytes([uint32]$p) }
    Add-Rule $ByteRules ('(\x01[\x04-\x0f]\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00)' + (ConvertTo-EscapedBytes $real)) ('$1' + $Latin1.GetString($fake).Replace('$', '$$'))
}

# IPv6: prefijos /64 e identificadores de interfaz, en texto y en binario.
$PrefixMap = @{}
$IidMap = @{}
$n = 0
foreach ($k in $prefixKeys) {
    $n++
    $fake = [byte[]]@(0x20, 0x01, 0x0D, 0xB8, 0x00, 0x01, 0x00, $n)
    $PrefixMap[$k] = $fake
    $realText = ConvertTo-PrefixText ([byte[]]($prefixBytes[$k] + [byte[]]::new(8)))
    $fakeText = ConvertTo-PrefixText ([byte[]]($fake + [byte[]]::new(8)))
    Add-Rule $TextRules ('(?<![0-9A-Fa-f:])' + (ConvertTo-CiPattern $realText '') + '(?![0-9A-Fa-f])') $fakeText
    Add-Rule $ByteRules (ConvertTo-EscapedBytes ([byte[]]$prefixBytes[$k])) $Latin1.GetString($fake).Replace('$', '$$')
}
$n = 0
foreach ($k in $iidKeys) {
    $n++
    $fake = [byte[]]@(0, 0, 0, 0, 0, 0, 0, $n)
    $IidMap[$k] = $fake
    Add-Rule $ByteRules (ConvertTo-EscapedBytes ([byte[]]$iidBytes[$k])) $Latin1.GetString($fake).Replace('$', '$$')
}

$AnyText = $null
if ($TextRules.Count -gt 0) {
    $AnyText = New-Object Text.RegularExpressions.Regex((($TextRules | ForEach-Object { '(?:' + $_.Pattern + ')' }) -join '|'))
}

# --- Aplicar las sustituciones ----------------------------------------------------------------

$Changed = @{ text = 0; hex = 0 }
$evaluator = [Text.RegularExpressions.MatchEvaluator] {
    param($m)
    $hexGroup = $m.Groups['hex']
    if ($hexGroup.Success) {
        $hex = $hexGroup.Value
        $orig = $Latin1.GetString((ConvertFrom-Hex $hex))
        $new = $orig
        foreach ($r in $ByteRules) { $new = $r.Regex.Replace($new, $r.Replacement) }
        if ($new -ceq $orig) { return $hex }
        $Changed.hex++
        return (ConvertTo-Hex $Latin1.GetBytes($new) ($hex -cmatch '[a-f]'))
    }
    $txt = $m.Groups['txt'].Value
    $new = $txt
    $trim = $txt.Trim()
    if ($trim.IndexOf(':') -ge 0) {
        $b = Get-Ipv6Bytes $trim
        if ($null -ne $b -and (Test-PersonalIpv6 $b)) { $new = $txt.Replace($trim, (Get-FakeIpv6 $b)) }
    }
    if ($null -ne $AnyText -and $AnyText.IsMatch($new)) {
        foreach ($r in $TextRules) { $new = $r.Regex.Replace($new, $r.Replacement) }
    }
    if ($new -cne $txt) { $Changed.text++ }
    return $new
}
$result = $NodeRegex.Replace($text, $evaluator)

# --- 4. Comprobaciones del resultado ----------------------------------------------------------

$finalCounts = Get-Counts (Read-XmlDocument $result)
foreach ($key in $filteredCounts.Keys) {
    if ($finalCounts[$key] -ne $filteredCounts[$key]) { throw "La anonimizacion ha cambiado la estructura XML ($key)." }
}
foreach ($l in $literals) {
    if ($result.IndexOf($l.Real, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw 'Queda un valor personal en texto normal (probablemente pegado a otra letra o cifra). Revisa el script.'
    }
}

# --- 5. Escribir UTF-8 sin BOM ----------------------------------------------------------------

$outDir = Split-Path -Parent $outFull
if (-not (Test-Path -LiteralPath $outDir)) { $null = New-Item -ItemType Directory -Path $outDir }
[IO.File]::WriteAllText($outFull, $result, $Utf8)

Write-Host ("Raiz <{0}>: recortados {1} caracteres de basura tras el cierre." -f $rootName, $garbage)
Write-Host ("Secciones conservadas: {0}" -f ($keptNames -join ', '))
Write-Host ("Secciones quitadas:    {0}" -f ($removed -join ', '))
Write-Host ("Datos personales: {0} nombre(s) de usuario, {1} nombre(s) de equipo buscados, {2} dominio(s) de SID, {3} prefijo(s) IPv6, {4} identificador(es) de interfaz IPv6." -f $names.Count, $computerSet.Count, $domains.Count, $prefixKeys.Count, $iidKeys.Count)
Write-Host ("Sustituciones: {0} nodo(s) de texto y {1} blob(s) hexadecimal(es)." -f $Changed.text, $Changed.hex)
Write-Host ("Recuentos: {0}" -f (($finalCounts.GetEnumerator() | ForEach-Object { '{0}={1}' -f $_.Key, $_.Value }) -join ', '))
Write-Host ("Escrito {0} ({1} bytes, UTF-8 sin BOM)." -f $OutputPath, (Get-Item -LiteralPath $outFull).Length)
