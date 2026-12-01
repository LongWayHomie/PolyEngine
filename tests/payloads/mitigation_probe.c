/* Reports ProcessSignaturePolicy/MicrosoftSignedOnly to a marker file.
 * Imports GetProcessMitigationPolicy directly: KERNEL32 forwarders it to
 * api-ms-win-core-processthreads-l1-1-1, so this also regression-tests the
 * RunPE API-set forwarder resolver.
 * Used by tests/blockdlls_test.ps1 to verify the --blockdlls opt-in. */
#include <windows.h>
#include <stdio.h>

int main(void) {
    PROCESS_MITIGATION_BINARY_SIGNATURE_POLICY policy;
    SecureZeroMemory(&policy, sizeof(policy));

    BOOL ok = GetProcessMitigationPolicy(GetCurrentProcess(), ProcessSignaturePolicy,
                                         &policy, sizeof(policy));

    FILE* f = NULL;
    if (_wfopen_s(&f, L"C:\\Users\\Public\\mitigation_probe.txt", L"w, ccs=UTF-8") != 0 || !f)
        return 2;

    fwprintf(f, L"ok=%d\nMicrosoftSignedOnly=%u\n",
             ok ? 1 : 0, (unsigned)policy.MicrosoftSignedOnly);
    fclose(f);
    return 0;
}
