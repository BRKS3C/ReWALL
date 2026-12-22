# Comprobaciones de la regla de oro (CLAUDE.md) antes de fusionar con main:
#   cargo fmt --all -- --check
#   cargo clippy --workspace --all-targets -- -D warnings
#   cargo clippy -p rewall-tests --all-targets --features admin-tests -- -D warnings
#   cargo test --workspace
#   scripts/logo (generador de assets/logo, con su propio workspace): fmt, clippy y que los .ico
#   sean los que salen de sus SVG
# Se ejecutan en orden desde la raiz del repositorio. Para en el primer fallo y devuelve su
# codigo de salida; si todo pasa, devuelve 0.
# Los tests de administrador van aparte (ver tests/README.md): aqui solo se compilan y se
# revisan con clippy (feature admin-tests), sin ejecutarlos.
#
# Uso: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\check.ps1
#
# Solo ASCII: PowerShell 5.1 lee los .ps1 sin BOM como ANSI.

$root = Split-Path -Parent $PSScriptRoot
$logo = 'scripts/logo/Cargo.toml'

$steps = @(
    @('fmt', '--all', '--', '--check'),
    @('clippy', '--workspace', '--all-targets', '--', '-D', 'warnings'),
    @('clippy', '-p', 'rewall-tests', '--all-targets', '--features', 'admin-tests', '--', '-D', 'warnings'),
    @('test', '--workspace'),
    @('fmt', '--manifest-path', $logo, '--', '--check'),
    @('clippy', '--release', '--manifest-path', $logo, '--', '-D', 'warnings'),
    @('run', '--release', '--manifest-path', $logo, '--', '--check')
)

Push-Location $root
try {
    foreach ($step in $steps) {
        $line = 'cargo ' + ($step -join ' ')
        Write-Host ''
        Write-Host "==> $line" -ForegroundColor Cyan
        & cargo @step
        $code = $LASTEXITCODE
        if ($code -ne 0) {
            Write-Host ''
            Write-Host "FALLO ($code): $line" -ForegroundColor Red
            exit $code
        }
    }
    Write-Host ''
    Write-Host 'OK: fmt, clippy, test y logo pasan.' -ForegroundColor Green
    exit 0
}
finally {
    Pop-Location
}
