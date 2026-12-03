#pragma once

#include <Windows.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * RFC 8439 ChaCha20-Poly1305.
 *
 * Both functions operate on caller-owned buffers. Open() verifies the tag
 * before writing plaintext, and supports plaintext == ciphertext for in-place
 * decryption. No CRT, heap or external crypto dependency is used.
 */

BOOL PayloadAead_Seal(const BYTE key[32], const BYTE nonce[12],
                      const BYTE* aad, SIZE_T aadLen,
                      const BYTE* plaintext, SIZE_T plaintextLen,
                      BYTE* ciphertext, BYTE tag[16]);

BOOL PayloadAead_Open(const BYTE key[32], const BYTE nonce[12],
                      const BYTE* aad, SIZE_T aadLen,
                      const BYTE* ciphertext, SIZE_T ciphertextLen,
                      const BYTE tag[16], BYTE* plaintext);

#ifdef __cplusplus
}
#endif
