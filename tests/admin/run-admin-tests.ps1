# Tests de administrador de ReWALL (tests/admin, feature admin-tests) y comprobacion de restos.
#
# Se lanza desde una consola normal con la tarea \Claude\AdminRunner (tests/README.md):
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script tests\admin\run-admin-tests.ps1 -TimeoutSec 1800
#
# 0. comprobar-carpetas-cargo.ps1: si otra cuenta puede escribir la configuracion de cargo o rustup de
#    una carpeta de arriba, no se lanza nada y sale con 1. Puede crear C:\.cargo, vacia y protegida.
# 1. cargo build -p rewall-cli -p rewall-service -p rewall-ui (el test de why --watch lanza rewall.exe
#    y los del servicio instalan los tres) y
#    cargo test -p rewall-tests --features admin-tests -- --test-threads=1 --nocapture
#    La salida va a target\admin-tests.log.
# 2. Restos: en una carpeta nueva de %TEMP% (fuera del repositorio), netsh wfp show filters
#    verbose=on y netsh wfp show state, y se buscan los GUID del proveedor y de la subcapa de
#    los tests (CLAUDE.md, "Seguridad"). Tiene que haber cero. La carpeta se borra al acabar:
#    lleva rutas, SID y el nombre del equipo.
# 3. Certificados de prueba de tests/admin/firma.rs (certificados-de-prueba.ps1 -Action
#    Comprobar): en los almacenes del usuario y de la maquina y en el registro. Tiene que haber
#    cero.
# 4. Named pipe (tests/admin/named_pipe.rs): que no quede ningun proceso, pipe, carpeta de
#    %ProgramFiles%, archivo de %TEMP% ni tarea programada de los tests. Tiene que haber cero.
# 5. Servicio (tests/admin/servicio.rs): ningun servicio ReWALL-test* ni su clave del registro, y su
#    carpeta, la de su historial en %ProgramData% (tests/admin/historial.rs) y su proceso, con los del
#    punto 4. Tiene que haber cero. Tampoco un arranque con la sesion (clave Run) ni un icono de
#    bandeja apuntado de ReWALL-test*, ni el registro de sus avisos (AppUserModelId en HKLM) o lo que
#    Windows apunta de ellos en el usuario.
# 6. Recogida de eventos de WFP (tests/admin/servicio_descartes.rs): igual que antes de los tests, con sus
#    palabras clave. Si no, se deja como estaba y es un fallo: la tenia que dejar asi el test.
# 7. Lo que un test no ha podido montar en este PC (lineas "NO PROBADO" del log) se ensena: no
#    es un fallo, pero tampoco esta probado, y va al informe.
# El resultado de los restos se anade al final del log. Sale con el codigo de cargo si los tests
# fallan, con 1 si quedan restos o no se pudieron comprobar, y con 0 si todo va bien.
#
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

$ErrorActionPreference = 'Continue'

# Raiz del repositorio: dos niveles por encima de tests\admin.
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $repo

# cargo se ejecuta aqui como administrador y obedece la configuracion de todas las carpetas de arriba:
# antes de nada, se comprueba que nadie mas puede escribirla ni crearla.
& (Join-Path $PSScriptRoot 'comprobar-carpetas-cargo.ps1') -Path $repo
if ($LASTEXITCODE -ne 0) {
    Write-Output 'NO SE LANZA cargo: otra cuenta podria ejecutar codigo como administrador.'
    exit 1
}
New-Item -ItemType Directory -Force (Join-Path $repo 'target') | Out-Null
$log = Join-Path $repo 'target\admin-tests.log'

# La recogida de eventos es de todo el PC. netsh no traduce ni el nombre de la opcion ni on y off.
function Get-Collection {
    $text = (netsh wfp show options netevents | Out-String) + (netsh wfp show options keywords | Out-String)
    if ($text -match 'netevents\s*=\s*(\w+)') { $events = $Matches[1].ToLower() } else { return $null }
    if ($text -match 'keywords\s*=\s*(\w+)') { return "netevents=$events keywords=$($Matches[1])" }
    return $null
}
$collectionBefore = Get-Collection

# El test de "rewall why --watch" lanza target\debug\rewall.exe, y los del servicio lo instalan con
# rewall-service.exe: se compilan antes (sin cambios, no hace nada).
cmd /c "cargo build -p rewall-cli -p rewall-service -p rewall-ui > target\admin-tests.log 2>&1"
cmd /c "cargo test -p rewall-tests --features admin-tests -- --test-threads=1 --nocapture >> target\admin-tests.log 2>&1"
$testExit = $LASTEXITCODE

# Proveedor y subcapa de los tests (CLAUDE.md). Nunca los de ReWALL.
$guids = @('3d4d005d-b15a-424e-adae-662b52d73c33', 'eb208613-0b6b-4415-b97c-e7deb022a719')
$tmp = Join-Path $env:TEMP ('ReWALL-restos-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $tmp | Out-Null
$found = -1
Push-Location $tmp
try {
    netsh wfp show filters verbose=on file=filters.xml | Out-Null
    $filtersExit = $LASTEXITCODE
    netsh wfp show state file=state.xml | Out-Null
    $stateExit = $LASTEXITCODE
    if ($filtersExit -eq 0 -and $stateExit -eq 0 -and (Test-Path filters.xml) -and (Test-Path state.xml)) {
        $found = 0
        foreach ($file in @('filters.xml', 'state.xml')) {
            foreach ($guid in $guids) {
                $found += @(Select-String -Path $file -Pattern $guid -SimpleMatch).Count
            }
        }
    }
}
finally {
    Pop-Location
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

if ($found -lt 0) {
    $line = 'RESTOS: no se pudieron comprobar (netsh fallo)'
}
elseif ($found -eq 0) {
    $line = 'RESTOS: 0 coincidencias del proveedor y la subcapa de los tests (netsh wfp show filters verbose=on y show state)'
}
else {
    $line = "RESTOS: $found coincidencias del proveedor o la subcapa de los tests: QUEDAN RESTOS"
}
Add-Content -Path $log -Value $line -Encoding ASCII

# Certificados de prueba: los quita cada test al acabar; aqui se comprueba que no queda ninguno.
$certScript = Join-Path $PSScriptRoot 'certificados-de-prueba.ps1'
$certOut = (& powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $certScript -Action Comprobar | Out-String).Trim()
$certExit = $LASTEXITCODE
if ($certExit -eq 0) {
    $certLine = "RESTOS: $certOut"
}
else {
    $certLine = "RESTOS: $certOut (QUEDAN RESTOS o no se pudieron comprobar)"
}
Add-Content -Path $log -Value $certLine -Encoding ASCII

# Named pipe. Los nombres empiezan por ReWALL-test; se dicen los tipos y cuantos, no las rutas.
$pipeLeft = @()
$pipeFailed = $false
try {
    $processes = @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
        $_.CommandLine -like '*ReWALL-test-*' -or $_.ExecutablePath -like "$env:ProgramFiles\ReWALL-test-*" })
    $pipes = @([System.IO.Directory]::GetFiles('\\.\pipe\') | Where-Object { $_ -like '*\ReWALL-test*' })
    $folders = @(Get-ChildItem -LiteralPath $env:ProgramFiles -Filter 'ReWALL-test*' -Force -ErrorAction Stop)
    $data = @(Get-ChildItem -LiteralPath $env:ProgramData -Filter 'ReWALL-test*' -Force -ErrorAction Stop)
    $files = @(Get-ChildItem -LiteralPath $env:TEMP -Force -ErrorAction Stop |
        Where-Object { $_.Name -like 'ReWALL-test-*' -or $_.Name -like 'ReWALL-admin-pipe-*' })
    $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskName -like 'ReWALL-test*' })
    if ($processes.Count) { $pipeLeft += "$($processes.Count) procesos" }
    if ($pipes.Count) { $pipeLeft += "$($pipes.Count) pipes" }
    if ($folders.Count) { $pipeLeft += "$($folders.Count) carpetas en ProgramFiles" }
    if ($data.Count) { $pipeLeft += "$($data.Count) carpetas en ProgramData" }
    if ($files.Count) { $pipeLeft += "$($files.Count) archivos en TEMP" }
    if ($tasks.Count) { $pipeLeft += "$($tasks.Count) tareas programadas" }
}
catch {
    $pipeFailed = $true
}
if ($pipeFailed) {
    $pipeLine = 'RESTOS: no se pudieron comprobar los del named pipe'
}
elseif ($pipeLeft.Count) {
    $pipeLine = 'RESTOS: del named pipe, ' + ($pipeLeft -join ', ') + ': QUEDAN RESTOS'
}
else {
    $pipeLine = 'RESTOS: 0 del named pipe (procesos, pipes, carpetas, archivos y tareas programadas)'
}
Add-Content -Path $log -Value $pipeLine -Encoding ASCII

# Servicios de prueba: los que ve Windows y las claves que queden en el registro.
$serviceLeft = -1
try {
    $services = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.Name -like 'ReWALL-test*' })
    $keys = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' -ErrorAction Stop |
        Where-Object { $_.PSChildName -like 'ReWALL-test*' })
    $serviceLeft = $services.Count + $keys.Count
}
catch {
    $serviceLeft = -1
}
if ($serviceLeft -lt 0) {
    $serviceLine = 'RESTOS: no se pudieron comprobar los del servicio'
}
elseif ($serviceLeft -eq 0) {
    $serviceLine = 'RESTOS: 0 del servicio (servicios y claves del registro)'
}
else {
    $serviceLine = "RESTOS: del servicio, $serviceLeft entre servicios y claves del registro: QUEDAN RESTOS"
}
Add-Content -Path $log -Value $serviceLine -Encoding ASCII

# Interfaz de prueba: arranques con la sesion y lo que Windows apunta de sus iconos.
$uiLeft = -1
try {
    $run = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -ErrorAction Stop
    $values = @($run.PSObject.Properties | Where-Object { $_.Name -like 'ReWALL-test*' })
    $icons = @(Get-ChildItem 'HKCU:\Control Panel\NotifyIconSettings' -ErrorAction Stop | Where-Object {
        $_.GetValue('ExecutablePath') -like '*ReWALL-test*' })
    $toasts = @(Get-ChildItem 'HKLM:\SOFTWARE\Classes\AppUserModelId' -ErrorAction SilentlyContinue)
    $toasts += @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Notifications\Settings' -ErrorAction SilentlyContinue)
    $toasts += @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\PushNotifications\Backup' -ErrorAction SilentlyContinue)
    $toasts = @($toasts | Where-Object { $_.PSChildName -like 'ReWALL-test*' })
    $uiLeft = $values.Count + $icons.Count + $toasts.Count
}
catch {
    $uiLeft = -1
}
if ($uiLeft -lt 0) {
    $uiLine = 'RESTOS: no se pudieron comprobar los de la interfaz'
}
elseif ($uiLeft -eq 0) {
    $uiLine = 'RESTOS: 0 de la interfaz (arranques con la sesion, iconos de bandeja y avisos apuntados)'
}
else {
    $uiLine = "RESTOS: de la interfaz, $uiLeft entre arranques, iconos y avisos apuntados: QUEDAN RESTOS"
}
Add-Content -Path $log -Value $uiLine -Encoding ASCII

# La recogida de eventos, como estaba.
$collectionAfter = Get-Collection
$collectionKept = $collectionBefore -and ($collectionAfter -eq $collectionBefore)
if ($collectionKept) {
    $collectionLine = "RESTOS: 0 en la recogida de eventos, que sigue como estaba ($collectionBefore)"
}
elseif ($collectionBefore) {
    $collectionBefore -match 'netevents=(\w+)' | Out-Null
    netsh wfp set options "netevents=$($Matches[1])" | Out-Null
    $collectionLine = "RESTOS: la recogida de eventos estaba $collectionBefore y ha quedado $collectionAfter; ahora, $(Get-Collection): QUEDABAN RESTOS"
}
else {
    $collectionLine = 'RESTOS: no se pudo comprobar la recogida de eventos'
}
Add-Content -Path $log -Value $collectionLine -Encoding ASCII

$notProven = @(Select-String -Path $log -Pattern '^NO PROBADO: ' | ForEach-Object { $_.Line })

Write-Output "cargo test: codigo $testExit (log en target\admin-tests.log)"
Write-Output $line
Write-Output $certLine
Write-Output $pipeLine
Write-Output $serviceLine
Write-Output $uiLine
Write-Output $collectionLine
$notProven | ForEach-Object { Write-Output $_ }

if ($testExit -ne 0) { exit $testExit }
if ($found -ne 0) { exit 1 }
if ($certExit -ne 0) { exit 1 }
if ($pipeFailed -or $pipeLeft.Count) { exit 1 }
if ($serviceLeft -ne 0) { exit 1 }
if ($uiLeft -ne 0) { exit 1 }
if (-not $collectionKept) { exit 1 }
exit 0
