# Tests de administrador de ReWALL (tests/admin, feature admin-tests) y comprobacion de restos.
#
# Se lanza desde una consola normal con la tarea \Claude\AdminRunner (tests/README.md):
#   powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\ClaudeAdmin\Invoke-Admin.ps1 -Script tests\admin\run-admin-tests.ps1 -TimeoutSec 1800
#
# 1. cargo build -p rewall-cli (el test de why --watch lanza rewall.exe) y
#    cargo test -p rewall-tests --features admin-tests -- --test-threads=1 --nocapture
#    La salida va a target\admin-tests.log.
# 2. Restos: en una carpeta nueva de %TEMP% (fuera del repositorio), netsh wfp show filters
#    verbose=on y netsh wfp show state, y se buscan los GUID del proveedor y de la subcapa de
#    los tests (CLAUDE.md, "Seguridad"). Tiene que haber cero. La carpeta se borra al acabar:
#    lleva rutas, SID y el nombre del equipo.
# 3. Certificados de prueba de tests/admin/firma.rs (certificados-de-prueba.ps1 -Action
#    Comprobar): en los almacenes del usuario y de la maquina y en el registro. Tiene que haber
#    cero.
# El resultado de los restos se anade al final del log. Sale con el codigo de cargo si los tests
# fallan, con 1 si quedan restos o no se pudieron comprobar, y con 0 si todo va bien.
#
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

$ErrorActionPreference = 'Continue'

# Raiz del repositorio: dos niveles por encima de tests\admin.
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $repo
New-Item -ItemType Directory -Force (Join-Path $repo 'target') | Out-Null
$log = Join-Path $repo 'target\admin-tests.log'

# El test de "rewall why --watch" lanza target\debug\rewall.exe: se compila antes (sin cambios,
# no hace nada).
cmd /c "cargo build -p rewall-cli > target\admin-tests.log 2>&1"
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

Write-Output "cargo test: codigo $testExit (log en target\admin-tests.log)"
Write-Output $line
Write-Output $certLine

if ($testExit -ne 0) { exit $testExit }
if ($found -ne 0) { exit 1 }
if ($certExit -ne 0) { exit 1 }
exit 0
