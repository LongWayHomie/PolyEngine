# Runs the full local verification suite in order.
# Do not run matrix/verify concurrently: the test payloads share the
# %TEMP%\polyengine_tests marker directory.
$ErrorActionPreference = 'Stop'
$scripts = @(
    'build_payloads.ps1',
    'run_matrix.ps1',
    'verify_stub_variants.ps1',
    'stub_text_hashes.ps1',
    'payload_stomp_test.ps1',
    'peb_spoof_test.ps1',
    'blockdlls_test.ps1',
    'format_tamper_test.ps1'
)

foreach ($s in $scripts) {
    Write-Host "=== $s ==="
    & (Join-Path $PSScriptRoot $s)
    if ($LASTEXITCODE -ne 0) { throw "$s failed (exit $LASTEXITCODE)" }
}

$aeadTests = Join-Path $PSScriptRoot 'bin\aead_vectors.exe'
if (Test-Path $aeadTests) {
    Write-Host '=== aead_vectors ==='
    & $aeadTests
    if ($LASTEXITCODE -ne 0) { throw "aead_vectors failed (exit $LASTEXITCODE)" }
}

$guiTests = Join-Path $PSScriptRoot '..\x64\Release\PolyEngine.GUI.Tests.exe'
if (Test-Path $guiTests) {
    Write-Host '=== PolyEngine.GUI.Tests ==='
    & (Resolve-Path $guiTests)
    if ($LASTEXITCODE -ne 0) { throw "GUI.Tests failed (exit $LASTEXITCODE)" }
}

Write-Host 'ALL TEST SUITES PASSED'
