#pragma once
#include <Windows.h>

#ifdef __cplusplus
extern "C" {
#endif

BOOL Unhook_RestoreAll(void);
BOOL Unhook_RestoreAllDeep(void);

#ifdef __cplusplus
}
#endif