#ifndef DECOY_IMPORTS_H
#define DECOY_IMPORTS_H

#include <Windows.h>

/*
 * ==========================================================================
 *  DECOY IMPORTS — synthetic benign import directory for the packed output
 *
 *  CZYM:  Appends a new .idata section holding a single import descriptor
 *         for kernel32.dll with the 73 exports an x64 MSVC GUI build with the
 *         static CRT imports (see kDecoyProfile in the .c — process/thread,
 *         heap, SEH, TLS/FLS, locale, stdio, in link order), plus matching
 *         INT/IAT thunk arrays. Hints come from the live kernel32 export table;
 *         unresolved entries fall back to 0 with a warning. Never called at runtime.
 *
 *  DLACZEGO: The CRT-free stub has an EMPTY import directory — a strong
 *         packer signal (every user-mode PE legitimately imports *something*).
 *         A small kernel32-only IAT is what a minimal MSVC GUI binary looks
 *         like, so the output stops standing out in static triage.  The set is
 *         fixed rather than sampled because the static UCRT's startup drags
 *         the same 73 entries into every such binary; all-zero hints would be
 *         their own tell, since no linker emits them.
 *
 *  JAK:    Runs as Builder Phase 11.5 — after the LAST resource update cycle
 *         (Phases 10/10.5/11) and before signing (Phase 12).  UpdateResource
 *         relocates sections on .rsrc growth and fixes up only the RESOURCE
 *         and BASERELOC directories, so a decoy planted earlier would end up
 *         with a stale DataDirectory[IMPORT].  Grows the image buffer
 *         (HeapReAlloc), appends the section header and raw data, updates
 *         NumberOfSections / SizeOfImage / SizeOfInitializedData /
 *         DataDirectory[IMPORT] / [IAT].  Hints are read from the kernel32
 *         mapped in the Builder process — the index into its AddressOfNames
 *         array, i.e. the slot the loader probes first.  IAT thunks initially
 *         mirror the INT (hint/name RVAs) — the loader overwrites them with
 *         resolved addresses at load time.  Refuses (returns FALSE) when a
 *         cert table is already present.
 * ==========================================================================
 */

#ifdef __cplusplus
extern "C" {
#endif

/* ppImage: in/out — PE image buffer, may be reallocated (HeapReAlloc).
 * pImageSize: in/out — buffer size in bytes, updated on growth.
 * Returns FALSE on malformed PE / no header room / allocation failure. */
BOOL DecoyImports_Apply(BYTE** ppImage, DWORD* pImageSize);

#ifdef __cplusplus
}
#endif

#endif /* DECOY_IMPORTS_H */
