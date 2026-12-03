#pragma once

#include "PayloadFormat.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PAYLOAD_FMT_OK              0u
#define PAYLOAD_FMT_ERR_FOOTER      103u
#define PAYLOAD_FMT_ERR_LAYOUT      104u
#define PAYLOAD_FMT_ERR_AUTH        105u
#define PAYLOAD_FMT_ERR_VERSION     106u
#define PAYLOAD_FMT_ERR_METADATA    107u

DWORD PayloadFooterMagic(const BYTE key[POLY_AEAD_KEY_LEN]);

void PayloadFormat_InitFooter(PAYLOAD_FOOTER* footer,
                              const BYTE key[POLY_AEAD_KEY_LEN],
                              const BYTE nonce_control[POLY_AEAD_NONCE_LEN],
                              const BYTE nonce_payload[POLY_AEAD_NONCE_LEN],
                              DWORD control_plain_len,
                              DWORD payload_plain_len);

SIZE_T PayloadFormat_DecodedSize(const PAYLOAD_FOOTER* footer);
SIZE_T PayloadFormat_EncodedSize(const PAYLOAD_FOOTER* footer);

BOOL PayloadFormat_LocateFooter(const BYTE* resource, SIZE_T resource_size,
                                PAYLOAD_FOOTER* out_footer,
                                SIZE_T* out_encoded_size,
                                DWORD* out_error);

BOOL PayloadFormat_DecodeRecords(const BYTE* resource, SIZE_T encoded_size,
                                const PAYLOAD_FOOTER* footer,
                                BYTE* decoded, SIZE_T decoded_size,
                                DWORD* out_error);

BOOL PayloadFormat_OpenControl(const PAYLOAD_FOOTER* footer,
                               const BYTE* control_cipher,
                               PAYLOAD_METADATA_V2* out_meta,
                               DWORD* out_error);

BOOL PayloadFormat_OpenPayload(const PAYLOAD_FOOTER* footer,
                               BYTE* payload_cipher,
                               DWORD* out_error);

#ifdef __cplusplus
}
#endif
