#pragma once

#include <Windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 *  Opsec.h - OPSEC module (process hiding, PEB spoofing, detection)
 * ========================================================================= */

void Opsec_SpoofPeb(const wchar_t* fakePath);

/* Patches six EtwEventWrite* exports in the process ntdll to xor eax,eax / ret,
 * blocking the EtwEventWrite family (not all user-mode ETW: direct NtTraceEvent
 * and kernel telemetry remain). Must be called after ApiHashing_InitHashes()
 * and Syscalls_Init(). */
BOOL Opsec_PatchEtw(void);

/* Patches AmsiScanBuffer in amsi.dll to mov eax,E_INVALIDARG / ret — but
 * ONLY when amsi.dll is already mapped (the host previously initialized AMSI;
 * Defender does not inject it into every process). Never loads amsi.dll
 * itself: an on-demand load would leave a fresh IOC in the PEB LDR list.
 * Soft-fail — caller continues on FALSE. */
BOOL Opsec_PatchAmsi(void);

/* Populated by Opsec_PatchEtw: 1..4 identifies which step failed, 0 on success. */
extern DWORD g_EtwFailStep;

#ifdef __cplusplus
}
#endif
