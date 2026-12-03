# Builds the test payloads (EXE / DLL / GUI EXE / shellcode) used by run_matrix.ps1.
# Requires VS2022 Community at the default install path; MASM/ml64 is needed
# only when shellcode_marker.asm is present.

$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'bin'
New-Item -ItemType Directory -Force -Path $out | Out-Null

$vcvars = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found: $vcvars" }

$src = Join-Path $PSScriptRoot 'payloads'
$root = Split-Path -Parent $PSScriptRoot
$bat = Join-Path $env:TEMP 'polyengine_build_payloads.cmd'

@"
@echo off
call "$vcvars" >nul 2>&1
cd /d "$out"
cl /nologo /O1 /MT /W3 "$src\exe_marker.c" user32.lib /Fe:exe_marker.exe
if errorlevel 1 exit /b 1
cl /nologo /O1 /MT /W3 "$src\dll_marker.c" user32.lib /LD /Fe:dll_marker.dll
if errorlevel 1 exit /b 2
cl /nologo /O1 /MT /W3 "$src\exe_gui.c" user32.lib /link /SUBSYSTEM:WINDOWS /ENTRY:WinMainCRTStartup /Fe:exe_gui.exe
if errorlevel 1 exit /b 3
cl /nologo /O1 /MT /W3 "$src\image_type_probe.c" /Fe:image_probe.exe
if errorlevel 1 exit /b 4
cl /nologo /O1 /MT /W3 "$src\mitigation_probe.c" /Fe:mitigation_probe.exe
if errorlevel 1 exit /b 5
cl /nologo /O1 /MT /W3 "$src\peb_probe.c" /Fe:peb_probe.exe
if errorlevel 1 exit /b 6
cl /nologo /O2 /W4 "$PSScriptRoot\aead_vectors.c" "$root\Engine\PayloadAead.c" /Fe:aead_vectors.exe
if errorlevel 1 exit /b 7
exit /b 0
"@ | Set-Content -Path $bat -Encoding ASCII

cmd /c "`"$bat`""
if ($LASTEXITCODE -ne 0) { throw "payload build failed (exit $LASTEXITCODE)" }

# Shellcode: assembled with ml64, linked as /DLL /NOENTRY, then .text extracted
# with dumpbin /rawdata:1 into shellcode.bin.
$scAsm = Join-Path $PSScriptRoot 'payloads\shellcode_marker.asm'
if (Test-Path $scAsm) {
    $scBat = Join-Path $env:TEMP 'polyengine_build_shellcode.cmd'
    @"
@echo off
call "$vcvars" >nul 2>&1
cd /d "$out"
ml64 /nologo /c "$scAsm" /Fo:shellcode_marker.obj
if errorlevel 1 exit /b 1
link /nologo /DLL /NOENTRY /OUT:shellcode_marker.dll shellcode_marker.obj
if errorlevel 1 exit /b 2
exit /b 0
"@ | Set-Content -Path $scBat -Encoding ASCII

    cmd /c "`"$scBat`""
    if ($LASTEXITCODE -ne 0) { throw "shellcode build failed (exit $LASTEXITCODE)" }

    $dumpbin = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC' -Recurse -Filter dumpbin.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match 'Hostx64\\x64' } | Select-Object -First 1 -ExpandProperty FullName
    if (-not $dumpbin) { throw 'dumpbin.exe not found under the VS2022 MSVC toolset' }

    $bytes = & $dumpbin /nologo /rawdata:1 (Join-Path $out 'shellcode_marker.dll') |
        Select-String -Pattern '^\s+[0-9A-F]+:' | ForEach-Object {
            ($_ -split ':', 2)[1].Trim() -split '\s+' | Where-Object { $_ -match '^[0-9A-F]{2}$' }
        } | ForEach-Object { [Convert]::ToByte($_, 16) }
    [IO.File]::WriteAllBytes((Join-Path $out 'shellcode.bin'), [byte[]]$bytes)
}

Get-ChildItem $out -File | Select-Object Name, Length
