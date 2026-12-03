# Functional matrix: packs every marker payload (EXE/DLL/GUI/shellcode) under
# several configurations and stub variants, runs the output, and asserts the
# marker file. Probe payloads are covered by their dedicated tests.
#
# Usage:  pwsh -Command "& .\tests\run_matrix.ps1 -Variants 0,6,9,16" [-KeepArtifacts]
# (PowerShell -File cannot parse a comma-separated int list; use -Command.)

param(
    [int[]]$Variants = @(0, 6, 9, 16),
    [switch]$KeepArtifacts
)

$ErrorActionPreference = 'Stop'
$root    = Split-Path -Parent $PSScriptRoot
$builder = Join-Path $root 'x64\Release\Builder.exe'
$stubDir = Join-Path $root 'x64\Release'
$binDir  = Join-Path $PSScriptRoot 'bin'
$outDir  = Join-Path $PSScriptRoot 'out'
$markerDir = Join-Path $env:TEMP 'polyengine_tests'

if (-not (Test-Path $builder)) { throw "Builder.exe not found: $builder" }
if (-not (Test-Path $binDir))  { throw "Payloads not built - run tests\build_payloads.ps1 first" }
foreach ($v in $Variants) {
    $candidate = Join-Path $stubDir "stub_v$v.bin"
    if (-not (Test-Path $candidate)) { throw "stub not found: $candidate (valid variants: 0..19)" }
}

New-Item -ItemType Directory -Force -Path $outDir, $markerDir | Out-Null

# Payload -> expected marker prefix and content tag
$cases = @(
    @{ Name = 'exe_default';   Payload = 'exe_marker.exe'; Args = @();                                Marker = 'exe_main_';    Expect = 'POLYENGINE_EXE_OK' }
    @{ Name = 'exe_overload';  Payload = 'exe_marker.exe'; Args = @('--overload');                    Marker = 'exe_main_';    Expect = 'POLYENGINE_EXE_OK' }
    @{ Name = 'exe_console';   Payload = 'exe_marker.exe'; Args = @('--show-console','--disable','uptime,screen,files'); Marker = 'exe_main_'; Expect = 'POLYENGINE_EXE_OK' }
    @{ Name = 'exe_unhook_all'; Payload = 'exe_marker.exe'; Args = @('--unhook-all'); Marker = 'exe_main_'; Expect = 'POLYENGINE_EXE_OK' }
    @{ Name = 'exe_blockdlls'; Payload = 'exe_marker.exe'; Args = @('--blockdlls'); Marker = 'exe_main_'; Expect = 'POLYENGINE_EXE_OK' }
    @{ Name = 'gui_default';   Payload = 'exe_gui.exe';    Args = @();                                Marker = 'gui_';         Expect = 'POLYENGINE_GUI_OK' }
    @{ Name = 'dll_dllmain';   Payload = 'dll_marker.dll'; Args = @();                                Marker = 'dll_dllmain_'; Expect = 'POLYENGINE_DLL_OK' }
    @{ Name = 'dll_export';    Payload = 'dll_marker.dll'; Args = @('--export','Start');              Marker = 'dll_start_';   Expect = 'POLYENGINE_DLL_OK' }
    @{ Name = 'dll_exportarg'; Payload = 'dll_marker.dll'; Args = @('--export','StartArg','--arg','argok'); Marker = 'dll_argok_'; Expect = 'POLYENGINE_DLL_OK' }
    @{ Name = 'dll_keepalive'; Payload = 'dll_marker.dll'; Args = @('--export','Start','--keep-alive'); Marker = 'dll_start_'; Expect = 'POLYENGINE_DLL_OK' }
)

$shellcode = Join-Path $binDir 'shellcode.bin'
if (Test-Path $shellcode) {
    # The shellcode writes to a fixed absolute path (it has no GetTempPath), so this
    # case carries its own marker directory instead of using $markerDir.
    $cases += @{ Name = 'sc_default'; Payload = 'shellcode.bin'; Args = @(); Marker = 'polyengine_sc'; Expect = 'POLYENGINE_SC_OK'; Dir = 'C:\Users\Public' }
}

$results = @()

foreach ($case in $cases) {
    foreach ($v in $Variants) {
        $label = "$($case.Name)_v$v"
        $payload = Join-Path $binDir $case.Payload
        $outExe  = Join-Path $outDir "$label.exe"
        $stub    = Join-Path $stubDir "stub_v$v.bin"

        $scanDir = if ($case.ContainsKey('Dir')) { $case.Dir } else { $markerDir }

        Get-ChildItem $scanDir -Filter "$($case.Marker)*.txt" -ErrorAction SilentlyContinue | Remove-Item -Force

        $buildArgs = @($payload, $outExe, '--stub', $stub) + $case.Args
        $build = & $builder @buildArgs 2>&1
        $buildOk = ($LASTEXITCODE -eq 0) -and (Test-Path $outExe)
        if (-not $buildOk) {
            $results += [pscustomobject]@{ Case = $label; Status = 'BUILD_FAIL'; Detail = ($build | Select-Object -Last 1) }
            continue
        }

        $proc = Start-Process -FilePath $outExe -PassThru -ErrorAction SilentlyContinue
        $deadline = (Get-Date).AddSeconds(12)
        $marker = $null
        while ((Get-Date) -lt $deadline) {
            $marker = Get-ChildItem $scanDir -Filter "$($case.Marker)*.txt" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($marker) { break }
            Start-Sleep -Milliseconds 200
        }

        if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }

        if (-not $marker) {
            $results += [pscustomobject]@{ Case = $label; Status = 'NO_MARKER'; Detail = 'payload produced no marker' }
            continue
        }

        $content = Get-Content $marker.FullName -Raw
        if ($content -match $case.Expect) {
            $results += [pscustomobject]@{ Case = $label; Status = 'PASS'; Detail = '' }
        } else {
            $results += [pscustomobject]@{ Case = $label; Status = 'BAD_CONTENT'; Detail = $content }
        }
    }
}

$results | Format-Table -AutoSize

$failed = @($results | Where-Object { $_.Status -ne 'PASS' })
if (-not $KeepArtifacts) {
    # A payload process may still be tearing down right after it wrote its marker,
    # holding the exe open. Kill leftovers, then retry the delete a few times.
    Get-Process -Name 'exe_*', 'gui_*', 'dll_*', 'sc_*' -ErrorAction SilentlyContinue |
        Stop-Process -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 5; $i++) {
        Get-ChildItem $outDir -Filter '*.exe' -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
        if (-not (Get-ChildItem $outDir -Filter '*.exe' -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 300
    }
}
if ($failed.Count -gt 0) {
    Write-Host "`nFAILED: $($failed.Count) / $($results.Count)" -ForegroundColor Red
    exit 1
}
Write-Host "`nALL PASS: $($results.Count) configurations" -ForegroundColor Green
exit 0
