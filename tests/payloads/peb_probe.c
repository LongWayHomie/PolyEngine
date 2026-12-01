/* PEB LDR probe — verifies that Opsec_SpoofPeb rewrites the main module's
 * BaseDllName/FullDllName, not only ProcessParameters->ImagePathName.
 * Writes C:\Users\Public\peb_probe.txt and exits. */
#include <windows.h>
#include <stdio.h>
#include <intrin.h>

typedef struct _PROBE_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} PROBE_UNICODE_STRING;

/* View based at InMemoryOrderLinks (same convention as Stub/Structs.h). */
typedef struct _PROBE_LDR_ENTRY {
    LIST_ENTRY InMemoryOrderLinks;
    PVOID Reserved1[2];
    PVOID DllBase;
    PVOID EntryPoint;
    PVOID Reserved3;
    PROBE_UNICODE_STRING FullDllName;
    PROBE_UNICODE_STRING BaseDllName;
} PROBE_LDR_ENTRY;

int wmain(void) {
    WCHAR modulePath[MAX_PATH] = L"";
    WCHAR fullName[256] = L"";
    WCHAR baseName[256] = L"";

    GetModuleFileNameW(NULL, modulePath, MAX_PATH);

    PBYTE peb = (PBYTE)__readgsqword(0x60);
    if (peb) {
        PBYTE ldr = *(PBYTE*)(peb + 0x18);
        if (ldr) {
            LIST_ENTRY* head = (LIST_ENTRY*)(ldr + 0x20);
            if (head->Flink != head) {
                PROBE_LDR_ENTRY* e = (PROBE_LDR_ENTRY*)head->Flink;
                if (e->FullDllName.Buffer)
                    wcsncpy_s(fullName, 256, e->FullDllName.Buffer, _TRUNCATE);
                if (e->BaseDllName.Buffer)
                    wcsncpy_s(baseName, 256, e->BaseDllName.Buffer, _TRUNCATE);
            }
        }
    }

    FILE* f = NULL;
    if (_wfopen_s(&f, L"C:\\Users\\Public\\peb_probe.txt", L"w, ccs=UTF-8") == 0 && f) {
        fwprintf(f, L"module=%ls\nfull=%ls\nbase=%ls\n", modulePath, fullName, baseName);
        fclose(f);
    }
    return 0;
}
