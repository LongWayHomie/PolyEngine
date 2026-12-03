# Reports the SHA-256 of the code section of every stub_v*.bin (or packed output)
# given, and how many of those hashes are distinct. Used to measure how many
# distinct code images the stub fan-out produces.
#
# Usage:
#   pwsh -File tests\stub_text_hashes.ps1                                # x64\Release\stub_v*.bin
#   pwsh -File tests\stub_text_hashes.ps1 -Path <dir> -Filter '*.exe'    # packed outputs
#   pwsh -File tests\stub_text_hashes.ps1 -Path <dir> -Filter '*.exe'    # any PE output

param(
    [string]$Path,
    [string]$Filter = 'stub_v*.bin'
)

$ErrorActionPreference = 'Stop'

function Get-CodeSectionHash {
    param([string]$File)

    $bytes = [System.IO.File]::ReadAllBytes($File)
    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        throw "not a PE file: $File"
    }

    $eLfanew = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($eLfanew -le 0 -or ($eLfanew + 24) -ge $bytes.Length) { throw "bad e_lfanew: $File" }
    if ([BitConverter]::ToUInt32($bytes, $eLfanew) -ne 0x00004550) { throw "bad PE signature: $File" }

    $coff          = $eLfanew + 4
    $numSections   = [BitConverter]::ToUInt16($bytes, $coff + 2)
    $optHeaderSize = [BitConverter]::ToUInt16($bytes, $coff + 16)
    $sectionTable  = $coff + 20 + $optHeaderSize

    # Code = executable. Stub binaries keep the linker name ".text"; packed outputs
    # have it renamed by StubMorph, so fall back to the largest executable section.
    $code = @()
    for ($i = 0; $i -lt $numSections; $i++) {
        $hdr = $sectionTable + ($i * 40)
        if (($hdr + 40) -gt $bytes.Length) { throw "section table truncated: $File" }

        $chars   = [BitConverter]::ToUInt32($bytes, $hdr + 36)
        $rawSize = [BitConverter]::ToUInt32($bytes, $hdr + 16)
        $rawPtr  = [BitConverter]::ToUInt32($bytes, $hdr + 20)
        if (($chars -band 0x20000000) -eq 0 -or $rawSize -eq 0) { continue }
        if (($rawPtr + $rawSize) -gt $bytes.Length) { throw "section range past EOF: $File" }

        $code += [pscustomobject]@{
            Name = [System.Text.Encoding]::ASCII.GetString($bytes, $hdr, 8).TrimEnd([char]0)
            Size = [int]$rawSize
            Ptr  = [int]$rawPtr
        }
    }

    if ($code.Count -eq 0) { throw "no executable section: $File" }
    $sel = $code | Where-Object Name -eq '.text' | Select-Object -First 1
    if (-not $sel) { $sel = $code | Sort-Object Size -Descending | Select-Object -First 1 }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash($bytes, $sel.Ptr, $sel.Size) }
    finally { $sha.Dispose() }

    [pscustomobject]@{
        File    = [System.IO.Path]::GetFileName($File)
        Section = $sel.Name
        Size    = $sel.Size
        Sha256  = ([BitConverter]::ToString($hash) -replace '-', '')
    }
}

if (-not $Path) { $Path = Join-Path (Split-Path -Parent $PSScriptRoot) 'x64\Release' }

$files = if (Test-Path $Path -PathType Container) {
    Get-ChildItem $Path -Filter $Filter | Sort-Object Name
} else {
    Get-Item $Path
}

if (-not $files) { throw "nothing matching $Filter found at $Path" }

$rows = foreach ($f in $files) { Get-CodeSectionHash -File $f.FullName }
$rows | Format-Table -AutoSize

$distinct = ($rows | Select-Object -ExpandProperty Sha256 -Unique).Count
Write-Host ("binaries: {0}   distinct code-section hashes: {1}" -f $rows.Count, $distinct)
