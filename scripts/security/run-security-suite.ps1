# Run the AegisCrypt Phase 10 security-validation suite on Windows.
#
# Optional tooling is reported as skipped when unavailable. A skipped dynamic
# check is not evidence that the check passed.
param(
    [switch]$Timing,
    [switch]$Dynamic
)

$ErrorActionPreference = "Stop"

Write-Host "== AegisCrypt security test suite =="
cargo test -p aegis-security-tests --locked --all-features

if ($Timing) {
    Write-Host "== Indicative AEAD timing assessment =="
    cargo test -p aegis-security-tests --locked --test timing_sidechannel -- --ignored --nocapture
} else {
    Write-Host "SKIP timing assessment (pass -Timing to run it)"
}

if (Get-Command cargo-audit -ErrorAction SilentlyContinue) {
    Write-Host "== cargo-audit =="
    cargo audit
} else {
    Write-Host "SKIP cargo-audit is not installed"
}

if (Get-Command cargo-deny -ErrorAction SilentlyContinue) {
    Write-Host "== cargo-deny =="
    cargo deny check
} else {
    Write-Host "SKIP cargo-deny is not installed"
}

if (Get-Command cargo-fuzz -ErrorAction SilentlyContinue) {
    Write-Host "== Build fuzz targets =="
    Push-Location fuzz
    try {
        cargo +nightly fuzz build
    } finally {
        Pop-Location
    }
} else {
    Write-Host "SKIP cargo-fuzz is not installed"
}

if ($Dynamic) {
    Write-Host "Dynamic memory-safety tools (Miri/ASan) require a nightly toolchain."
    Write-Host "Run: cargo +nightly miri test -p aegis-primitives --lib"
} else {
    Write-Host "SKIP Miri/ASan (pass -Dynamic for instructions)"
}

Write-Host "Security checks completed. Record skips and limitations in the Phase 10 report."
