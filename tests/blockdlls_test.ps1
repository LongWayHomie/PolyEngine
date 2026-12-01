# Verifies --blockdlls: MicrosoftSignedOnly is 0 by default and 1 with the
# switch. Uses tests/payloads/mitigation_probe.c.
param(
    [string]$Stub = 'stub_v0.bin'
)

$ErrorActionPreference = 'Stop'
$root    = Split-Path -Parent $PSScriptRoot
$builder = Join-Path $root 'x64\Release\Builder.exe'
$stub    = Join-Path $root "x64\Release\$Stub"
$payload = Join-Path $PSScriptRoot 'bin\mitigation_probe.exe'
$outDir  = Join-Path $PSScriptRoot 'out'
$probe   = 'C:\Users\Public\mitigation_probe.txt'

if (-not (Test-Path $builder)) { throw "Builder.exe not found: $builder" }
if (-not (Test-Path $stub))    { throw "stub not found: $stub" }
if (-not (Test-Path $payload)) { throw "payload not built - run tests\build_payloads.ps1" }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function Invoke-Mode([string]$Name, [string[]]$Extra) {
    $out = Join-Path $outDir "$Name.exe"
    Remove-Item $probe -Force -ErrorAction SilentlyContinue
    & $builder $payload $out --stub $stub @Extra *> $null
    if (-not (Test-Path $out)) { throw "$Name`: Builder produced no output" }

    $p = Start-Process -FilePath $out -Wait -PassThru
    Start-Sleep -Milliseconds 300
    if (-not (Test-Path $probe)) { throw "$Name`: probe wrote nothing (exit $($p.ExitCode))" }
    $text = Get-Content $probe -Raw
    Remove-Item $out -Force
    Remove-Item $probe -Force
    return $text
}

$off = Invoke-Mode 'blockdlls_off' @()
$on  = Invoke-Mode 'blockdlls_on'  @('--blockdlls')

Write-Output "default:      $($off.Trim())"
Write-Output "--blockdlls:  $($on.Trim())"

if ($off -notmatch 'MicrosoftSignedOnly=0') {
    throw "default is not blockdlls-off"
}
if ($on -notmatch 'MicrosoftSignedOnly=1') {
    throw "--blockdlls did not set MicrosoftSignedOnly"
}

Write-Output 'PASS: default = off, --blockdlls = on'
