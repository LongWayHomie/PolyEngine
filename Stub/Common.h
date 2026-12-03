#pragma once

#include <Windows.h>

/* POLY_SEED is the per-binary index 0..19; POLY_VARIANT is 0..3 and picks the
 * OPSEC phase order. POLY_SEED drives additional code-path diversity below. */
#ifndef POLY_SEED
#define POLY_SEED 0
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* 
 * =========================================================================
 *  Common.h - Common definitions and custom CRT implementations
 * =========================================================================
 * 
 * Module replacing standard CRT (C Runtime Library) functions.
 * Required for compilation without /NODEFAULTLIB.
 */

/* Custom memory functions (marked as built-in) */
void* __cdecl custom_memset(void* pTarget, int value, size_t cbTarget);
void* __cdecl custom_memcpy(void* dest, const void* src, size_t count);
int   __cdecl custom_memcmp(const void* p1, const void* p2, size_t count);

/* Custom string functions */
SIZE_T custom_strlen(const char* str);
SIZE_T custom_wcslen(const wchar_t* str);
int custom_wcsicmp(const wchar_t* s1, const wchar_t* s2);
int custom_strcmp(const char* s1, const char* s2);

/* TRUE when an import-module name is an API-set contract (api-ms-win-* /
 * ext-ms-*). Prefixes are XOR-encoded in .rdata — no plaintext anchor. */
BOOL custom_is_api_set(const char* name);

/* Custom random number generator XORshift */
void custom_srand(unsigned int seed);
int custom_rand(void);

/* Loader process exit code.
 * Debug: preserve distinct codes for diagnosing failure steps.
 * Release: always 0 — distinct exit codes are a behavioral fingerprint. */
#if defined(_DEBUG)
#define LOADER_EXIT(code) ((UINT)(code))
#else
#define LOADER_EXIT(code) ((UINT)0)
#endif

/* Soft-fail protection-restore diagnostics.
 * A failed NtProtect restore leaves the patched page writable; aborting would
 * turn an OPSEC degradation into a failed run, so the loader continues and
 * records the event here. The mask is inspectable in a Debug build. */
#define OPSEC_DIAG_ETW_RESTORE_FAIL       (1u << 0)
#define OPSEC_DIAG_UNHOOK_RESTORE_FAIL    (1u << 1)
#define OPSEC_DIAG_PE_SECTION_PROT_FAIL   (1u << 2)
#define OPSEC_DIAG_PE_HEADER_RO_FAIL      (1u << 3)
#define OPSEC_DIAG_AMSI_RESTORE_FAIL      (1u << 4)
#define OPSEC_DIAG_PAYLOAD_STOMP_FALLBACK (1u << 5)
#define OPSEC_DIAG_ETW_SECONDARY_FAIL     (1u << 6)
#define OPSEC_DIAG_UNHOOK_DEEP_EMPTY     (1u << 7)
extern volatile DWORD g_OpsecDiag;

#ifdef __cplusplus
}
#endif
