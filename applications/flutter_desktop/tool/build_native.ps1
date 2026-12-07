# Builds the Rust AegisCrypt engine as a Windows MSVC DLL.
$ErrorActionPreference = "Stop"

$packageRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$repoRoot = (Resolve-Path (Join-Path $packageRoot "..\..")).Path

$cargo = Join-Path $env:USERPROFILE ".cargo\bin\cargo.exe"
if (-not (Test-Path $cargo)) {
    $cargo = "cargo"
}

& $cargo build -p aegis-ffi --release --target x86_64-pc-windows-msvc `
    --manifest-path (Join-Path $repoRoot "Cargo.toml")
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed with exit code $LASTEXITCODE"
}

$dll = Join-Path $repoRoot "target\x86_64-pc-windows-msvc\release\aegis_ffi.dll"
if (-not (Test-Path $dll)) {
    throw "Build succeeded but $dll is missing."
}
Write-Output "Built native engine: $dll"
