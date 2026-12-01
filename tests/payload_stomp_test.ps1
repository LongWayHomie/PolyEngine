# Verifies --payload-stomp: the payload image base is MEM_IMAGE when the
# switch is on, and MEM_PRIVATE by default. Uses tests/payloads/image_type_probe.c.
param(
    [string]$Stub = 'stub_v0.bin'
)

$ErrorActionPreference = 'Stop'
$root    = Split-Path -Parent $PSScriptRoot
$builder = Join-Path $root 'x64\Release\Builder.exe'
$stub    = Join-Path $root "x64\Release\$Stub"
$payload = Join-Path $PSScriptRoot 'bin\image_probe.exe'
$outDir  = Join-Path $PSScriptRoot 'out'
$probe   = 'C:\Users\Public\image_probe.txt'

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

$private = Invoke-Mode 'image_private' @()
$stomp   = Invoke-Mode 'image_stomp'   @('--payload-stomp')

Write-Output "default:  $($private.Trim())"
Write-Output "stomp:    $($stomp.Trim())"

if ($private -notmatch 'type=0x20000') {
    throw "default payload is not MEM_PRIVATE (0x20000)"
}
if ($stomp -notmatch 'type=0x1000000') {
    throw "--payload-stomp payload is not MEM_IMAGE (0x1000000)"
}

Write-Output 'PASS: default = MEM_PRIVATE, --payload-stomp = MEM_IMAGE'
