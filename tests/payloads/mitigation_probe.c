/* Reports ProcessSignaturePolicy/MicrosoftSignedOnly to a marker file.
 * Resolves GetProcessMitigationPolicy dynamically from kernelbase: the
 * kernel32 export is an API-set forwarder, which RunPE's import resolver
 * does not load (it only follows real modules already in the PEB).
 * Used by tests/blockdlls_test.ps1 to verify the --blockdlls opt-in. */
#include <windows.h>
#include <stdio.h>

typedef BOOL (WINAPI *pfnGetProcessMitigationPolicy_t)(
    HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);

int main(void) {
    HMODULE hKb = GetModuleHandleW(L"kernelbase.dll");
    pfnGetProcessMitigationPolicy_t pGetPolicy = hKb
        ? (pfnGetProcessMitigationPolicy_t)GetProcAddress(hKb, "GetProcessMitigationPolicy")
        : NULL;

    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY policy;
    SecureZeroMemory(&policy, sizeof(policy));

    BOOL ok = pGetPolicy
        ? pGetPolicy(GetCurrentProcess(), ProcessSignaturePolicy, &policy, sizeof(policy))
        : FALSE;

    FILE* f = NULL;
    if (_wfopen_s(&f, L"C:\\Users\\Public\\mitigation_probe.txt", L"w, ccs=UTF-8") != 0 || !f)
        return 2;

    fwprintf(f, L"api=%d\nok=%d\nMicrosoftSignedOnly=%u\n",
             pGetPolicy ? 1 : 0, ok ? 1 : 0, (unsigned)policy.MicrosoftSignedOnly);
    fclose(f);
    return 0;
}
