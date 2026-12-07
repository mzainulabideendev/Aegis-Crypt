# Builds the native engine and the Windows release bundle.
$ErrorActionPreference = "Stop"

$packageRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$env:FLUTTER_SUPPRESS_ANALYTICS = "true"

& (Join-Path $PSScriptRoot "build_native.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "Native engine build failed."
}

Push-Location $packageRoot
try {
    & flutter --no-version-check pub get
    if ($LASTEXITCODE -ne 0) { throw "flutter pub get failed." }
    & flutter --no-version-check analyze
    if ($LASTEXITCODE -ne 0) { throw "flutter analyze failed." }
    & flutter --no-version-check test
    if ($LASTEXITCODE -ne 0) { throw "flutter test failed." }
    & flutter --no-version-check build windows --release
    if ($LASTEXITCODE -ne 0) { throw "flutter build windows failed." }
} finally {
    Pop-Location
}

$exe = Join-Path $packageRoot "build\windows\x64\runner\Release\aegiscrypt.exe"
$dll = Join-Path $packageRoot "build\windows\x64\runner\Release\aegis_ffi.dll"
Write-Output "Windows executable: $exe"
Write-Output "Native engine:      $dll"
