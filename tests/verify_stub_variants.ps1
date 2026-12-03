# Smoke-tests every stub variant: packs one small payload with --stub <bin>,
# runs the packed exe, and asserts the payload wrote its marker file. Verifies
# that the per-variant /ORDER code layout still produces a working loader.
#
# Usage:  pwsh -File tests\verify_stub_variants.ps1 [-StubDir <dir>] [-Payload <exe>] [-Builder <exe>] [-KeepArtifacts]
#
# Defaults: stub dir = x64\Release, payload = tests\bin\exe_marker.exe,
#           Builder = x64\Release\Builder.exe (falls back to Builder\x64\Release).

param(
    [string]$StubDir,
    [string]$Payload,
    [string]$Builder,
    [switch]$KeepArtifacts
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if (-not $StubDir) { $StubDir = Join-Path $root 'x64\Release' }
if (-not $Payload) { $Payload = Join-Path $PSScriptRoot 'bin\exe_marker.exe' }
if (-not $Builder) {
    foreach ($c in @('x64\Release\Builder.exe', 'Builder\x64\Release\Builder.exe')) {
        $p = Join-Path $root $c
        if (Test-Path $p) { $Builder = $p; break }
    }
}

if (-not (Test-Path $Builder))  { throw "Builder.exe not found - build the Builder project first" }
if (-not (Test-Path $Payload))  { throw "payload not found: $Payload (run tests\build_payloads.ps1)" }

$stubs = @(Get-ChildItem $StubDir -Filter 'stub_v*.bin' | Sort-Object Name)
if ($stubs.Count -eq 0) { throw "no stub_v*.bin in $StubDir" }

$outDir    = Join-Path $PSScriptRoot 'out'
$markerDir = Join-Path $env:TEMP 'polyengine_tests'
New-Item -ItemType Directory -Force -Path $outDir, $markerDir | Out-Null

# Uptime/screen/recent-files are lab-environment checks, and the hammer delay is
# pure wall clock - drop them so a variant that never reaches the payload still
# gets reported as a failure instead of a timeout. --overload exercises the
# ModuleOverload_Alloc path on every seed (run_matrix covers the stomp path).
$args = @('--disable', 'uptime,screen,files,hammer', '--overload')

$results = @()
foreach ($stub in $stubs) {
    $outExe = Join-Path $outDir ("verify_" + $stub.BaseName + ".exe")
    Remove-Item $outExe -Force -ErrorAction SilentlyContinue

    $before = @(Get-ChildItem $markerDir -Filter 'exe_main_*.txt' -ErrorAction SilentlyContinue |
                Select-Object -ExpandProperty Name)

    $build = & $Builder $Payload $outExe '--stub' $stub.FullName @args 2>&1
    if (-not (Test-Path $outExe)) {
        $results += [pscustomobject]@{ Stub = $stub.Name; Status = 'BUILD_FAIL'; Detail = ($build | Select-Object -Last 1) }
        continue
    }

    $proc = Start-Process -FilePath $outExe -PassThru -ErrorAction SilentlyContinue
    $deadline = (Get-Date).AddSeconds(15)
    $marker = $null
    while ((Get-Date) -lt $deadline) {
        $marker = Get-ChildItem $markerDir -Filter 'exe_main_*.txt' -ErrorAction SilentlyContinue |
                  Where-Object { $before -notcontains $_.Name } | Select-Object -First 1
        if ($marker) { break }
        Start-Sleep -Milliseconds 150
    }

    if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }

    if (-not $marker) {
        $results += [pscustomobject]@{ Stub = $stub.Name; Status = 'NO_MARKER'; Detail = 'payload did not run' }
        continue
    }

    $content = $null
    for ($i = 0; $i -lt 5 -and $null -eq $content; $i++) {
        try { $content = Get-Content $marker.FullName -Raw -ErrorAction Stop }
        catch { Start-Sleep -Milliseconds 100 }
    }
    $status = if ($content -and $content -match 'POLYENGINE_EXE_OK') { 'PASS' } else { 'BAD_CONTENT' }
    $results += [pscustomobject]@{ Stub = $stub.Name; Status = $status; Detail = '' }
}

$results | Format-Table -AutoSize

if (-not $KeepArtifacts) {
    Get-ChildItem $outDir -Filter 'verify_stub_v*.exe' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
    Get-ChildItem $markerDir -Filter 'exe_main_*.txt' -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
}

$failed = @($results | Where-Object { $_.Status -ne 'PASS' })
if ($failed.Count -gt 0) {
    Write-Host ("FAILED: {0} / {1}" -f $failed.Count, $results.Count) -ForegroundColor Red
    exit 1
}
Write-Host ("ALL PASS: {0} stub variants" -f $results.Count) -ForegroundColor Green
exit 0
