#include "DecoyImports.h"
#include <stdio.h>
#include <string.h>

/*
 * kernel32 import profile of an x64 /SUBSYSTEM:WINDOWS build with the static
 * CRT (/MT), in link order — dumped from a v143 reference binary.  Measured:
 * /O1 /O2 /GL all yield these same 73 entries, because __acrt_initialize pulls
 * the whole locale and stdio chain in regardless of what the program itself
 * uses.  /MTd (debug CRT) is NOT invariant — it adds 22 debug-heap/locale/
 * console imports (95 total) — so this is the release /MT set specifically.
 * That makes it a real import table, not a hand-picked API surface — and the
 * modal MSVC IAT, so it cannot be used to cluster our samples.
 *
 * Entries marked (fwd) are kernel32 exports that forward to ntdll; a genuine
 * MSVC binary's IAT is full of them and the loader follows the forwarder, so
 * they resolve here exactly like they do there.
 */
static const char* const kDecoyProfile[] = {
    /* __security_init_cookie */
    "QueryPerformanceCounter",
    "GetCurrentProcessId",
    "GetCurrentThreadId",
    "GetSystemTimeAsFileTime",
    "InitializeSListHead",                  /* (fwd) CRT heap init */
    /* x64 SEH / C++ unwinder */
    "RtlCaptureContext",
    "RtlLookupFunctionEntry",
    "RtlVirtualUnwind",
    "IsDebuggerPresent",
    /* _invoke_watson / __report_gsfailure path */
    "UnhandledExceptionFilter",
    "SetUnhandledExceptionFilter",
    "GetStartupInfoW",
    "IsProcessorFeaturePresent",
    "GetModuleHandleW",
    "RtlUnwindEx",
    "GetLastError",
    "SetLastError",
    /* __acrt_lock */
    "EnterCriticalSection",                 /* (fwd) */
    "LeaveCriticalSection",                 /* (fwd) */
    "DeleteCriticalSection",                /* (fwd) */
    "InitializeCriticalSectionAndSpinCount",
    /* per-thread data of the static CRT */
    "TlsAlloc",
    "TlsGetValue",
    "TlsSetValue",
    "TlsFree",
    "FreeLibrary",
    "GetProcAddress",
    "LoadLibraryExW",
    "EncodePointer",                        /* (fwd) */
    "RaiseException",
    "RtlPcToFileHeader",
    /* C stdio, linked in even for /SUBSYSTEM:WINDOWS */
    "GetStdHandle",
    "WriteFile",
    "GetModuleFileNameW",
    "GetCurrentProcess",
    "ExitProcess",
    "TerminateProcess",
    "GetModuleHandleExW",
    "HeapAlloc",                            /* (fwd) */
    "HeapFree",
    "FindClose",
    "FindFirstFileExW",
    "FindNextFileW",
    /* locale init */
    "IsValidCodePage",
    "GetACP",
    "GetOEMCP",
    "GetCPInfo",
    /* environment / command line */
    "GetCommandLineA",
    "GetCommandLineW",
    "MultiByteToWideChar",
    "WideCharToMultiByte",
    "GetEnvironmentStringsW",
    "FreeEnvironmentStringsW",
    "SetStdHandle",
    "GetFileType",
    "GetStringTypeW",
    /* fiber-local storage */
    "FlsAlloc",
    "FlsGetValue",
    "FlsSetValue",
    "FlsFree",
    "InitializeCriticalSectionEx",
    "VirtualProtect",
    "LCMapStringW",
    "GetProcessHeap",
    "HeapSize",                             /* (fwd) */
    "HeapReAlloc",                          /* (fwd) */
    "FlushFileBuffers",
    "GetConsoleOutputCP",
    "GetConsoleMode",
    "SetFilePointerEx",
    "CreateFileW",
    "CloseHandle",
    "WriteConsoleW",
};
#define DECOY_PROFILE_COUNT (sizeof(kDecoyProfile) / sizeof(kDecoyProfile[0]))

static DWORD DecoyAlignUp(DWORD v, DWORD a) { return (v + a - 1) & ~(a - 1); }

/* --------------------------------------------------------------------------
 *  Hint resolution
 *
 *  The hint in an IMAGE_IMPORT_BY_NAME entry is the index the loader probes
 *  first in the export AddressOfNames array (LdrpSnapIAT compares
 *  AddressOfNames[Hint] against the name, then falls back to a binary search).
 *  It is NOT the value in AddressOfNameOrdinals — that one indexes
 *  AddressOfFunctions.  For kernel32 the two differ (base-1 ordinals plus
 *  name/ordinal reordering), so writing the ordinal would make every first
 *  probe miss.  link.exe writes neither: it copies whatever hint its SDK
 *  import library carried at lib-build time, which drifts by a few slots from
 *  the live table.  A zero hint is only a fallback for unresolved exports
 *  (and for a failed kernel32 lookup); it is not the normal profile.
 * -------------------------------------------------------------------------- */

typedef struct {
    const BYTE*  pBase;
    const DWORD* pNames;        /* AddressOfNames — the hint index space */
    DWORD        nameCount;
    DWORD        imageSpan;     /* SizeOfImage, for RVA bounds checks */
} DecoyExports;

static BOOL DecoyOpenKernel32(DecoyExports* exp) {
    const BYTE* pModule = (const BYTE*)GetModuleHandleW(L"kernel32.dll");
    if (!pModule) return FALSE;

    const IMAGE_DOS_HEADER* pDos = (const IMAGE_DOS_HEADER*)pModule;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    if (pDos->e_lfanew < 0 || (DWORD)pDos->e_lfanew >= 0x1000) return FALSE;

    const IMAGE_NT_HEADERS64* pNt = (const IMAGE_NT_HEADERS64*)(pModule + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    if (pNt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return FALSE;

    const DWORD span = pNt->OptionalHeader.SizeOfImage;
    const IMAGE_DATA_DIRECTORY* pDir =
        &pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!pDir->VirtualAddress || pDir->VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > span)
        return FALSE;

    const IMAGE_EXPORT_DIRECTORY* pExp =
        (const IMAGE_EXPORT_DIRECTORY*)(pModule + pDir->VirtualAddress);
    if (!pExp->NumberOfNames || pExp->NumberOfNames > 0x8000) return FALSE;
    if (pExp->AddressOfNames >= span) return FALSE;

    exp->pBase     = pModule;
    exp->pNames    = (const DWORD*)(pModule + pExp->AddressOfNames);
    exp->nameCount = pExp->NumberOfNames;
    exp->imageSpan = span;
    return TRUE;
}

/* Index of `name` in AddressOfNames, or -1.  Linear scan beats a binary search
 * here: 73 names against ~1700 exports is a few hundred microseconds, and it
 * does not depend on the name array being sorted. */
static int DecoyFindHintIndex(const DecoyExports* exp, const char* name) {
    for (DWORD i = 0; i < exp->nameCount; i++) {
        if (exp->pNames[i] >= exp->imageSpan) continue;
        if (strcmp((const char*)(exp->pBase + exp->pNames[i]), name) == 0)
            return (int)i;
    }
    return -1;
}

BOOL DecoyImports_Apply(BYTE** ppImage, DWORD* pImageSize) {
    BYTE*  pBase    = *ppImage;
    DWORD  fileSize = *pImageSize;

    if (fileSize < 0x400) return FALSE;

    PIMAGE_DOS_HEADER pDos = (PIMAGE_DOS_HEADER)pBase;
    if (pDos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    if ((DWORD)pDos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > fileSize) return FALSE;

    PIMAGE_NT_HEADERS pNt = (PIMAGE_NT_HEADERS)(pBase + pDos->e_lfanew);
    if (pNt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    if (pNt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return FALSE;

    /* Already has imports — nothing to decoy. */
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress)
        return TRUE;

    /* Refuse to append past a certificate table (file-offset based, at EOF). */
    if (pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress)
        return FALSE;

    DWORD secAlign  = pNt->OptionalHeader.SectionAlignment;
    DWORD fileAlign = pNt->OptionalHeader.FileAlignment;
    WORD  nSec      = pNt->FileHeader.NumberOfSections;
    PIMAGE_SECTION_HEADER pSecs = IMAGE_FIRST_SECTION(pNt);

    /* Room for one more section header?  It must fit before the first
     * section's raw data and inside SizeOfHeaders. */
    DWORD firstRaw = 0xFFFFFFFF;
    for (WORD s = 0; s < nSec; s++) {
        if (pSecs[s].PointerToRawData && pSecs[s].PointerToRawData < firstRaw)
            firstRaw = pSecs[s].PointerToRawData;
    }
    DWORD hdrLimit = pNt->OptionalHeader.SizeOfHeaders;
    if (firstRaw < hdrLimit) hdrLimit = firstRaw;
    if ((DWORD)((BYTE*)(pSecs + nSec + 1) - pBase) > hdrLimit) return FALSE;

    const DWORD nFuncs = (DWORD)DECOY_PROFILE_COUNT;

    /* One hint per name, resolved from the kernel32 mapped in this process. */
    WORD  hint[DECOY_PROFILE_COUNT];
    DWORD hintMiss = 0;
    {
        DecoyExports exp;
        BOOL bExports = DecoyOpenKernel32(&exp);
        for (DWORD i = 0; i < nFuncs; i++) {
            int idx = bExports ? DecoyFindHintIndex(&exp, kDecoyProfile[i]) : -1;
            hint[i] = (idx < 0) ? 0 : (WORD)idx;
            if (idx < 0) hintMiss++;
        }
    }

    /* Lay out the section content:
     *   [2 descriptors][INT thunks][IAT thunks][hint/name entries]["kernel32.dll"] */
    const DWORD nThunk = nFuncs + 1;                    /* +1 null terminator */
    const DWORD offINT = 2 * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    const DWORD offIAT = offINT + nThunk * sizeof(ULONGLONG);

    DWORD nameRva[DECOY_PROFILE_COUNT];
    DWORD cur = offIAT + nThunk * sizeof(ULONGLONG);
    for (DWORD i = 0; i < nFuncs; i++) {
        nameRva[i] = cur;
        cur += sizeof(WORD) + (DWORD)strlen(kDecoyProfile[i]) + 1;
        if (cur & 1) cur++;                 /* hint/name entries are WORD-aligned */
    }
    const DWORD offDllName   = cur;
    cur += (DWORD)sizeof("kernel32.dll");
    const DWORD contentSize  = cur;

    __declspec(align(8)) BYTE content[4096];
    if (contentSize > sizeof(content)) return FALSE;

    /* New section geometry. */
    PIMAGE_SECTION_HEADER pLast  = &pSecs[nSec - 1];
    DWORD newVA      = DecoyAlignUp(pLast->VirtualAddress + pLast->Misc.VirtualSize, secAlign);
    DWORD newRaw     = DecoyAlignUp(fileSize, fileAlign);
    DWORD newRawSize = DecoyAlignUp(contentSize, fileAlign);

    /* Grow the image; HeapReAlloc + HEAP_ZERO_MEMORY zeroes the new range
     * (file-alignment padding between old EOF and newRaw included). */
    BYTE* pNew = (BYTE*)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                    pBase, newRaw + newRawSize);
    if (!pNew) return FALSE;

    /* Re-parse after realloc. */
    pBase = pNew;
    pDos  = (PIMAGE_DOS_HEADER)pBase;
    pNt   = (PIMAGE_NT_HEADERS)(pBase + pDos->e_lfanew);
    pSecs = IMAGE_FIRST_SECTION(pNt);

    /* Fill descriptors + thunk arrays (RVA = newVA + content offset). */
    memset(content, 0, contentSize);

    PIMAGE_IMPORT_DESCRIPTOR pDesc = (PIMAGE_IMPORT_DESCRIPTOR)(content);
    pDesc[0].OriginalFirstThunk = newVA + offINT;
    pDesc[0].TimeDateStamp      = 0;        /* unbound, as link.exe emits */
    pDesc[0].ForwarderChain     = 0;
    pDesc[0].Name               = newVA + offDllName;
    pDesc[0].FirstThunk         = newVA + offIAT;
    /* pDesc[1] stays zeroed — terminator. */

    ULONGLONG* pINT = (ULONGLONG*)(content + offINT);
    for (DWORD i = 0; i < nFuncs; i++) {
        memcpy(content + nameRva[i], &hint[i], sizeof(WORD));
        memcpy(content + nameRva[i] + sizeof(WORD), kDecoyProfile[i],
               strlen(kDecoyProfile[i]) + 1);
        pINT[i] = (ULONGLONG)(newVA + nameRva[i]);
    }
    /* IAT mirrors the INT until the loader snaps it to resolved addresses. */
    memcpy(content + offIAT, content + offINT, nThunk * sizeof(ULONGLONG));
    memcpy(content + offDllName, "kernel32.dll", sizeof("kernel32.dll"));

    memcpy(pBase + newRaw, content, contentSize);

    /* Section header. */
    PIMAGE_SECTION_HEADER pNewSec = &pSecs[nSec];
    memset(pNewSec, 0, sizeof(IMAGE_SECTION_HEADER));
    memcpy(pNewSec->Name, ".idata", 6);
    pNewSec->Misc.VirtualSize = contentSize;
    pNewSec->VirtualAddress   = newVA;
    pNewSec->SizeOfRawData    = newRawSize;
    pNewSec->PointerToRawData = newRaw;
    pNewSec->Characteristics  = IMAGE_SCN_CNT_INITIALIZED_DATA |
                                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

    pNt->FileHeader.NumberOfSections = nSec + 1;
    pNt->OptionalHeader.SizeOfImage  = DecoyAlignUp(newVA + contentSize, secAlign);
    /* link.exe defines SizeOfInitializedData as the sum of
     * AlignUp(VirtualSize, FileAlignment) over the initialized-data sections,
     * which for this section is exactly its raw size. */
    pNt->OptionalHeader.SizeOfInitializedData += newRawSize;
    pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = newVA;
    pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size           = 2 * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].VirtualAddress    = newVA + offIAT;
    pNt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IAT].Size              = nThunk * sizeof(ULONGLONG);

    *ppImage    = pBase;
    *pImageSize = newRaw + newRawSize;

    if (hintMiss)
        printf("[!] DecoyImports: %lu/%lu hints unresolved, wrote 0\n", hintMiss, nFuncs);
    printf("[+] Decoy import directory: .idata (%lu kernel32 imports, RVA 0x%08lX)\n",
           nFuncs, newVA);
    return TRUE;
}
