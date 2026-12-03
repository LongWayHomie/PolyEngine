#include "PayloadEnvelope.h"
#include "PayloadAead.h"
#include "EntropyCodec.h"
#include <string.h>

static DWORD Load32LE(const BYTE* p) {
    return (DWORD)p[0]
         | ((DWORD)p[1] << 8)
         | ((DWORD)p[2] << 16)
         | ((DWORD)p[3] << 24);
}

DWORD PayloadFooterMagic(const BYTE key[POLY_AEAD_KEY_LEN]) {
    DWORD magic = 0;
    for (int i = 0; i < 8; i++) magic ^= Load32LE(key + i * 4);
    return magic;
}

void PayloadFormat_InitFooter(PAYLOAD_FOOTER* footer,
                              const BYTE key[POLY_AEAD_KEY_LEN],
                              const BYTE nonce_control[POLY_AEAD_NONCE_LEN],
                              const BYTE nonce_payload[POLY_AEAD_NONCE_LEN],
                              DWORD control_plain_len,
                              DWORD payload_plain_len) {
    memset(footer, 0, sizeof(*footer));
    footer->format_version = (WORD)POLY_PAYLOAD_FORMAT_VERSION;
    footer->footer_size = (WORD)sizeof(*footer);
    footer->algorithm = (BYTE)POLY_AEAD_ALG_CHACHA20_POLY1305;
    footer->control_plain_len = control_plain_len;
    footer->payload_plain_len = payload_plain_len;
    memcpy(footer->key, key, POLY_AEAD_KEY_LEN);
    memcpy(footer->nonce_control, nonce_control, POLY_AEAD_NONCE_LEN);
    memcpy(footer->nonce_payload, nonce_payload, POLY_AEAD_NONCE_LEN);
    footer->magic = PayloadFooterMagic(key);
}

SIZE_T PayloadFormat_DecodedSize(const PAYLOAD_FOOTER* footer) {
    SIZE_T control = (SIZE_T)footer->control_plain_len + POLY_AEAD_TAG_LEN;
    SIZE_T payload = (SIZE_T)footer->payload_plain_len + POLY_AEAD_TAG_LEN;
    if (control < POLY_AEAD_TAG_LEN || payload < POLY_AEAD_TAG_LEN) return 0;
    return control + payload;
}

SIZE_T PayloadFormat_EncodedSize(const PAYLOAD_FOOTER* footer) {
    SIZE_T decoded = PayloadFormat_DecodedSize(footer);
    if (decoded == 0 || decoded > ((SIZE_T)-1) / 2) return 0;
    return decoded * 2;
}

BOOL PayloadFormat_LocateFooter(const BYTE* resource, SIZE_T resource_size,
                                PAYLOAD_FOOTER* out_footer,
                                SIZE_T* out_encoded_size,
                                DWORD* out_error) {
    if (!resource || !out_footer || !out_encoded_size ||
        resource_size < sizeof(PAYLOAD_FOOTER)) {
        if (out_error) *out_error = PAYLOAD_FMT_ERR_FOOTER;
        return FALSE;
    }

    SIZE_T search = resource_size > POLY_FOOTER_SEARCH_LEN
                  ? POLY_FOOTER_SEARCH_LEN : resource_size;

    for (SIZE_T pad = 0; pad < search; pad++) {
        if (resource_size < sizeof(PAYLOAD_FOOTER) + pad) break;

        const BYTE* p = resource + resource_size - sizeof(PAYLOAD_FOOTER) - pad;
        PAYLOAD_FOOTER candidate;
        memcpy(&candidate, p, sizeof(candidate));

        if (candidate.format_version != POLY_PAYLOAD_FORMAT_VERSION ||
            candidate.footer_size != sizeof(PAYLOAD_FOOTER) ||
            candidate.algorithm != POLY_AEAD_ALG_CHACHA20_POLY1305 ||
            candidate.control_plain_len != sizeof(PAYLOAD_METADATA_V2) ||
            candidate.payload_plain_len == 0 ||
            candidate.magic != PayloadFooterMagic(candidate.key)) {
            continue;
        }

        SIZE_T encoded = PayloadFormat_EncodedSize(&candidate);
        if (encoded == 0 ||
            encoded + sizeof(PAYLOAD_FOOTER) + pad != resource_size) {
            continue;
        }

        *out_footer = candidate;
        *out_encoded_size = encoded;
        if (out_error) *out_error = PAYLOAD_FMT_OK;
        return TRUE;
    }

    if (out_error) *out_error = PAYLOAD_FMT_ERR_FOOTER;
    return FALSE;
}

BOOL PayloadFormat_DecodeRecords(const BYTE* resource, SIZE_T encoded_size,
                                const PAYLOAD_FOOTER* footer,
                                BYTE* decoded, SIZE_T decoded_size,
                                DWORD* out_error) {
    if (!resource || !footer || !decoded ||
        decoded_size != PayloadFormat_DecodedSize(footer) ||
        encoded_size != decoded_size * 2 ||
        decoded_size > 0xFFFFFFFFu) {
        if (out_error) *out_error = PAYLOAD_FMT_ERR_LAYOUT;
        return FALSE;
    }

    BYTE alphabet[16];
    EntropyDeriveAlphabet(footer->key, alphabet);
    EntropyDecode(decoded, resource, (DWORD)decoded_size, alphabet);

    if (out_error) *out_error = PAYLOAD_FMT_OK;
    return TRUE;
}

BOOL PayloadFormat_OpenControl(const PAYLOAD_FOOTER* footer,
                               const BYTE* control_cipher,
                               PAYLOAD_METADATA_V2* out_meta,
                               DWORD* out_error) {
    if (!footer || !control_cipher || !out_meta ||
        footer->control_plain_len != sizeof(PAYLOAD_METADATA_V2)) {
        if (out_error) *out_error = PAYLOAD_FMT_ERR_LAYOUT;
        return FALSE;
    }

    if (!PayloadAead_Open(footer->key, footer->nonce_control,
                          (const BYTE*)footer, sizeof(*footer),
                          control_cipher, footer->control_plain_len,
                          control_cipher + footer->control_plain_len,
                          (BYTE*)out_meta)) {
        if (out_error) *out_error = PAYLOAD_FMT_ERR_AUTH;
        return FALSE;
    }

    if (out_meta->stub_size == 0 ||
        out_meta->stub_size >= footer->payload_plain_len) {
        if (out_error) *out_error = PAYLOAD_FMT_ERR_METADATA;
        return FALSE;
    }

    if (out_error) *out_error = PAYLOAD_FMT_OK;
    return TRUE;
}

BOOL PayloadFormat_OpenPayload(const PAYLOAD_FOOTER* footer,
                               BYTE* payload_cipher,
                               DWORD* out_error) {
    if (!footer || !payload_cipher || footer->payload_plain_len == 0) {
        if (out_error) *out_error = PAYLOAD_FMT_ERR_LAYOUT;
        return FALSE;
    }

    if (!PayloadAead_Open(footer->key, footer->nonce_payload,
                          (const BYTE*)footer, sizeof(*footer),
                          payload_cipher, footer->payload_plain_len,
                          payload_cipher + footer->payload_plain_len,
                          payload_cipher)) {
        if (out_error) *out_error = PAYLOAD_FMT_ERR_AUTH;
        return FALSE;
    }

    if (out_error) *out_error = PAYLOAD_FMT_OK;
    return TRUE;
}
