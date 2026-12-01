# Verifies that Opsec_SpoofPeb rewrites the main module's LDR names, not only
# ProcessParameters. Uses tests/payloads/peb_probe.c.
param(
    [string]$Stub = 'stub_v0.bin'
)

$ErrorActionPreference = 'Stop'
$root    = Split-Path -Parent $PSScriptRoot
$builder = Join-Path $root 'x64\Release\Builder.exe'
$stub    = Join-Path $root "x64\Release\$Stub"
$payload = Join-Path $PSScriptRoot 'bin\peb_probe.exe'
$outDir  = Join-Path $PSScriptRoot 'out'
$probe   = 'C:\Users\Public\peb_probe.txt'

if (-not (Test-Path $builder)) { throw "Builder.exe not found: $builder" }
if (-not (Test-Path $stub))    { throw "stub not found: $stub" }
if (-not (Test-Path $payload)) { throw "payload not built - run tests\build_payloads.ps1" }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

Remove-Item $probe -Force -ErrorAction SilentlyContinue
$out = Join-Path $outDir 'peb_spoof.exe'
& $builder $payload $out --stub $stub --spoof-name RuntimeBroker.exe *> $null
if (-not (Test-Path $out)) { throw 'Builder produced no output' }

$p = Start-Process -FilePath $out -Wait -PassThru
Start-Sleep -Milliseconds 300
if (-not (Test-Path $probe)) { throw "probe wrote nothing (exit $($p.ExitCode))" }

$text = Get-Content $probe -Raw
Remove-Item $out -Force
Remove-Item $probe -Force

Write-Output $text.Trim()
foreach ($needle in @(
    'module=C:\Windows\System32\RuntimeBroker.exe',
    'full=C:\Windows\System32\RuntimeBroker.exe',
    'base=RuntimeBroker.exe')) {
    if ($text -notmatch [regex]::Escape($needle)) {
        throw "missing expected LDR value: $needle"
    }
}

Write-Output 'PASS: ImagePathName + LDR BaseDllName/FullDllName spoofed'
