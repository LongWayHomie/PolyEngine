/*
 * ==========================================================================
 *  Syscalls.h – Indirect Syscalls via FreshyCalls SSN sort and HellsHall
 * ==========================================================================
 */

#ifndef SYSCALLS_H
#define SYSCALLS_H

#include <Windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Initialize the Syscall environment.
 * Parses process ntdll's Export Directory, sorts Zw* RVAs to derive SSNs
 * (FreshyCalls), records a per-stub `syscall; ret` site for every intact Zw*
 * stub, and keeps one shared clean site as the fallback for stubs without an
 * intact tail.
 */
BOOL Syscalls_Init(void);

BOOL Syscalls_GetParamsByHash(DWORD dwApiHash, PDWORD pdwSsn, PVOID* ppTrampoline);
void SetSyscallParams(DWORD SSN, PVOID Trampoline);
NTSTATUS HellsHallSyscall(void);

#ifdef __cplusplus
}
#endif

#endif /* SYSCALLS_H */
