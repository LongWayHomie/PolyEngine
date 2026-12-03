#ifndef PE_BUILDER_H
#define PE_BUILDER_H

#include <Windows.h>
#include "PayloadFormat.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * BuildInfectedPE now receives the complete v2 resource:
 *
 *   entropy_encoded(control_record || payload_record) || PAYLOAD_FOOTER
 *
 * Builder owns metadata construction and AEAD; this module only performs the
 * stub morph, writes the output PE and embeds the resource under a random
 * RT_RCDATA ID.  The Stub enumerates RT_RCDATA (no fixed ID) and then locates
 * the footer inside that resource by PAYLOAD_FOOTER.
 */
BOOL BuildInfectedPE(const char* stubPath, const char* outputPath,
                     const BYTE* resourceBuffer, SIZE_T resourceSize);

BOOL ReadFileToBuffer(const char* filePath, BYTE** outBuffer, DWORD* outSize);
BOOL WriteBufferToFile(const char* filePath, const BYTE* inBuffer, DWORD inSize);

#ifdef __cplusplus
}
#endif

#endif /* PE_BUILDER_H */
