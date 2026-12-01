# Generates a linker /ORDER file for one stub variant.
#
# The stub build fans out to N binaries (see BuildAllLoaderVariants in
# Stub.vcxproj). Each binary gets POLY_VARIANT = i % 4 (OPSEC step order) plus a
# per-binary random function order produced here: a random subset of the stub's
# own .text functions, shuffled, fed to link.exe via /ORDER:@file. Functions that
# are not listed keep their natural linker order and are placed after the listed
# ones, so a partial list is enough to give every binary a distinct code layout.
#
# The candidate names are read straight from the COFF symbol tables of the
# variant's own .obj files, which makes the list self-maintaining: adding or
# removing a function changes the next build's pool automatically, no checked-in
# name list to update. Only C-linkage symbols are used - MSVC's /ORDER matcher
# rejects C++ mangled names (LNK4037), so `?`-decorated symbols are skipped.
#
# Usage (invoked by Stub.vcxproj, or by hand for debugging):
#   powershell -File Stub\gen_order_file.ps1 -ObjDir Stub\x64\Release\v0 `
#                                              -Seed 0 -OutFile order_v0.txt
#
# Determinism: same objects + same seed => same order file. The RNG is a plain
# 32-bit xorshift so the result does not depend on the PowerShell/.NET version.

param(
    [Parameter(Mandatory = $true)][string]$ObjDir,
    [Parameter(Mandatory = $true)][int]$Seed,
    [Parameter(Mandatory = $true)][string]$OutFile,
    [ValidateRange(1, 100)][int]$Coverage = 60
)

$ErrorActionPreference = 'Stop'

# --- deterministic RNG ------------------------------------------------------
$script:rngState = [int64](([int64]$Seed * 2654435761 + 0x9E3779B9) % 4294967296)
if ($script:rngState -eq 0) { $script:rngState = 0x9E3779B9 }

function Get-RandomBelow([int]$Limit) {
    $x = $script:rngState
    $x = $x -bxor (($x -shl 13) -band 0xFFFFFFFF)
    $x = $x -bxor ($x -shr 17)
    $x = $x -bxor (($x -shl 5) -band 0xFFFFFFFF)
    $x = $x -band 0xFFFFFFFF
    $script:rngState = $x
    return [int]($x % $Limit)
}

# --- COFF symbol table reader ----------------------------------------------
# Returns the names of externally visible C-linkage functions defined in a
# .text section.  Layout used: IMAGE_FILE_HEADER (20 B) + section headers
# (40 B each) + IMAGE_SYMBOL records (18 B each) + string table.
function Get-CoffTextFunctions([string]$Path) {
    $b = [System.IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 20) { return @() }

    $numSections = [BitConverter]::ToUInt16($b, 2)
    $symPtr      = [BitConverter]::ToInt32($b, 8)
    $numSyms     = [BitConverter]::ToInt32($b, 12)
    $optSize     = [BitConverter]::ToUInt16($b, 16)
    if ($symPtr -le 0 -or $numSyms -le 0) { return @() }

    $secTable = 20 + $optSize
    $strTable = $symPtr + (18 * $numSyms)

    # Section index (1-based) -> is it a .text section?
    $isText = @{}
    for ($i = 0; $i -lt $numSections; $i++) {
        $off = $secTable + ($i * 40)
        if ($off + 40 -gt $b.Length) { break }
        $raw  = [System.Text.Encoding]::ASCII.GetString($b, $off, 8)
        $zero = $raw.IndexOf([char]0)
        $name = if ($zero -lt 0) { $raw } else { $raw.Substring(0, $zero) }
        if ($name -like '/*') {
            # Long section name: "/<decimal string-table offset>".
            $so   = $strTable + [int]$name.Substring(1)
            $name = Read-StringAt $b $so
        }
        $isText[$i + 1] = $name -like '.text*'
    }

    $names = New-Object System.Collections.Generic.List[string]
    $s = 0
    while ($s -lt $numSyms) {
        $off = $symPtr + ($s * 18)
        if ($off + 18 -gt $b.Length) { break }

        $name = $null
        if ([BitConverter]::ToUInt32($b, $off) -eq 0) {
            $name = Read-StringAt $b ($strTable + [BitConverter]::ToUInt32($b, $off + 4))
        } else {
            $raw = [System.Text.Encoding]::ASCII.GetString($b, $off, 8)
            $zero = $raw.IndexOf([char]0)
            $name = if ($zero -lt 0) { $raw } else { $raw.Substring(0, $zero) }
        }

        $section  = [int][BitConverter]::ToInt16($b, $off + 12)
        $type     = [BitConverter]::ToUInt16($b, $off + 14)
        $storage  = $b[$off + 16]
        $auxCount = $b[$off + 17]

        # StorageClass 2 = External, Type & 0x20 = function, section > 0 = defined.
        if ($section -gt 0 -and ($type -band 0x20) -ne 0 -and $storage -eq 2 -and
            $isText.ContainsKey($section) -and $isText[$section] -and
            $name -and -not $name.StartsWith('?') -and -not $name.StartsWith('.') -and
            -not $name.StartsWith('$') -and -not $name.StartsWith('__')) {
            $names.Add($name)
        }

        $s += 1 + $auxCount
    }
    return $names
}

function Read-StringAt($bytes, [int]$Offset) {
    if ($Offset -le 0 -or $Offset -ge $bytes.Length) { return '' }
    $end = $Offset
    while ($end -lt $bytes.Length -and $bytes[$end] -ne 0) { $end++ }
    return [System.Text.Encoding]::ASCII.GetString($bytes, $Offset, $end - $Offset)
}

# --- main -------------------------------------------------------------------
if (-not (Test-Path $ObjDir)) { throw "ObjDir not found: $ObjDir" }
$objs = @(Get-ChildItem $ObjDir -Filter '*.obj' | Sort-Object Name)
if ($objs.Count -eq 0) { throw "no .obj files in $ObjDir" }

$pool = New-Object System.Collections.Generic.List[string]
foreach ($o in $objs) {
    foreach ($n in (Get-CoffTextFunctions $o.FullName)) {
        if (-not $pool.Contains($n)) { $pool.Add($n) }
    }
}

if ($pool.Count -eq 0) {
    throw ("no orderable functions found in $ObjDir - /ORDER needs one externally visible " +
           "C-linkage function per COMDAT (check FunctionLevelLinking=/Gy in the project)")
}

# Fisher-Yates over the pool, then take the first <Coverage>% (still random order).
$shuffled = $pool.ToArray()
for ($i = $shuffled.Count - 1; $i -gt 0; $i--) {
    $j = Get-RandomBelow ($i + 1)
    $tmp = $shuffled[$i]; $shuffled[$i] = $shuffled[$j]; $shuffled[$j] = $tmp
}

$take = [int][Math]::Ceiling($shuffled.Count * $Coverage / 100.0)
$take = [Math]::Max(1, [Math]::Min($take, $shuffled.Count))

$dir = Split-Path -Parent $OutFile
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
[System.IO.File]::WriteAllLines($OutFile, [string[]]$shuffled[0..($take - 1)],
    (New-Object System.Text.UTF8Encoding($false)))

Write-Host ("[Stub] order file (seed {0}): {1} of {2} functions -> {3}" -f
    $Seed, $take, $shuffled.Count, $OutFile)
