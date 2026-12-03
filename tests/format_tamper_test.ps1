# Builds a v2 artifact, verifies it, then mutates the authenticated control
# nonce in the footer.  --verify must reject the modified artifact without
# executing the payload.
$ErrorActionPreference = 'Stop'

$root    = Split-Path -Parent $PSScriptRoot
$builder = Join-Path $root 'x64\Release\Builder.exe'
$payload = Join-Path $PSScriptRoot 'bin\exe_marker.exe'
$stub    = Join-Path $root 'x64\Release\stub_v0.bin'
$outDir  = Join-Path $PSScriptRoot 'out'
$good    = Join-Path $outDir 'format_verify_good.exe'
$bad     = Join-Path $outDir 'format_verify_bad.exe'

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

if (-not (Test-Path $builder)) { throw "Builder.exe not found: $builder" }
if (-not (Test-Path $payload)) { throw "test payload not found: $payload" }
if (-not (Test-Path $stub))    { throw "stub not found: $stub" }

& $builder $payload $good --stub $stub | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path $good)) {
    throw "v2 smoke build failed (exit $LASTEXITCODE)"
}

& $builder --verify $good | Out-Null
if ($LASTEXITCODE -ne 0) { throw "fresh v2 artifact failed --verify" }

$bytes = [IO.File]::ReadAllBytes($good)
$footerOffset = -1
for ($i = 0; $i -le $bytes.Length - 76; $i++) {
    if ([BitConverter]::ToUInt32($bytes, $i + 12) -ne 256) { continue }
    if ([BitConverter]::ToUInt16($bytes, $i + 4) -ne 2) { continue }
    if ([BitConverter]::ToUInt16($bytes, $i + 6) -ne 76) { continue }
    if ($bytes[$i + 8] -ne 1) { continue }

    [uint32]$xor = 0
    for ($j = 0; $j -lt 8; $j++) {
        $xor = $xor -bxor [BitConverter]::ToUInt32($bytes, $i + 20 + $j * 4)
    }
    if ([BitConverter]::ToUInt32($bytes, $i) -eq $xor) {
        $footerOffset = $i
        break
    }
}

if ($footerOffset -lt 0) { throw "could not locate v2 footer in $good" }

# nonce_control starts 52 bytes into the footer.
$bytes[$footerOffset + 52] = $bytes[$footerOffset + 52] -bxor 1
[IO.File]::WriteAllBytes($bad, $bytes)

& $builder --verify $bad 2>&1 | Out-Null
$badExit = $LASTEXITCODE
Remove-Item $bad -Force -ErrorAction SilentlyContinue

if ($badExit -eq 0) {
    throw "modified control nonce was accepted by --verify"
}

# Mutate the first payload ciphertext byte.  The footer lets us derive the
# resource start and the fixed control record footprint.
$bytes = [IO.File]::ReadAllBytes($good)
$controlPlain = [BitConverter]::ToUInt32($bytes, $footerOffset + 12)
$payloadPlain = [BitConverter]::ToUInt32($bytes, $footerOffset + 16)
$encodedSize = 2 * ($controlPlain + 16 + $payloadPlain + 16)
$payloadCipherOffset = $footerOffset - $encodedSize + 2 * ($controlPlain + 16)
if ($payloadCipherOffset -lt 0 -or $payloadCipherOffset -ge $footerOffset) {
    throw "could not derive payload ciphertext offset"
}
$bytes[$payloadCipherOffset] = $bytes[$payloadCipherOffset] -bxor 1
[IO.File]::WriteAllBytes($bad, $bytes)

& $builder --verify $bad 2>&1 | Out-Null
$badExit = $LASTEXITCODE
Remove-Item $bad -Force -ErrorAction SilentlyContinue
if ($badExit -eq 0) {
    throw "modified payload ciphertext was accepted by --verify"
}

Remove-Item $good -Force -ErrorAction SilentlyContinue
Write-Host 'PASS: v2 verify accepts fresh artifact and rejects modified control nonce/payload byte'
exit 0
