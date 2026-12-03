#ifndef RUNPE_H
#define RUNPE_H

#include <Windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Maps and executes a PE from memory in the current process.
 *
 * peFileSize  — size of the decompressed PE image in pPeFile; all header/section
 *               geometry is bounds-checked against it before any dereference.
 * exportHash  — Djb2 hash of the DLL export to invoke after DllMain, seeded with exportSeed.
 *               Pass 0 to skip export invocation (always ignored for EXE payloads).
 * exportSeed  — per-build seed for Djb2 (first key-material DWORD from the v2 footer).
 * pExportArg  — null-terminated string passed to the export function, or NULL.
 * PreExecuteCb — called after payload-source cleanup, before TLS callbacks, PEB
 *                update, EXE header RO-protect and entry-point execution. It is
 *                not literally the last syscall point; use for OPSEC cleanup
 *                (e.g., StackSpoof_Cleanup).
 * opsecFlags  — metadata flag DWORD; OPSEC_FLAG_SHOW_CONSOLE turns the CUI console
 *               window visible and rebinds stdin/stdout/stderr to it.
 * pPreMappedBase — optional MEM_IMAGE view (ModuleImage_Map) to map the payload
 *               into instead of a private allocation; NULL = private RW mapping.
 */
DWORD RunPE(BYTE* pPeFile, DWORD peFileSize, DWORD exportHash, DWORD exportSeed, LPCSTR pExportArg, void (*PreExecuteCb)(void), DWORD opsecFlags, PVOID pPreMappedBase);

/* Creates (or reuses) the console for CUI payloads and applies OPSEC_FLAG_SHOW_CONSOLE.
 * The Stub calls it before Loader_DecryptExec only in the --show-console path;
 * RunPE also calls it on the default path, after payload DLLs may already be loaded. */
void  RunPE_SetupConsole(DWORD opsecFlags);

#ifdef __cplusplus
}
#endif

#endif /* RUNPE_H */
