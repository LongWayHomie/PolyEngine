/* Writes the memory type of its own image base:
 *   0x1000000 = MEM_IMAGE   (--payload-stomp: host DLL backing)
 *   0x20000   = MEM_PRIVATE (default: NtAllocateVirtualMemory image)
 * Used by tests/payload_stomp_test.ps1. */
#include <windows.h>
#include <stdio.h>

int main(void) {
    HMODULE base = GetModuleHandleW(NULL);
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(base, &mbi, sizeof(mbi))) return 1;

    FILE* f = NULL;
    if (_wfopen_s(&f, L"C:\\Users\\Public\\image_probe.txt", L"w, ccs=UTF-8") != 0 || !f)
        return 2;

    fwprintf(f, L"type=0x%lX\nbase=%p\n", (unsigned long)mbi.Type, (void*)base);
    fclose(f);
    return 0;
}
