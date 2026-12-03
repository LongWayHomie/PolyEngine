/*
 * PayloadAead.c - RFC 8439 ChaCha20-Poly1305
 *
 * Deliberately self-contained: Builder and the CRT-free Stub both compile this
 * file. No heap, no CRT allocation and no external crypto provider.
 */

#include "PayloadAead.h"

#define POLY_MASK26 0x03ffffffu

static DWORD Load32(const BYTE* p) {
    return (DWORD)p[0]
         | ((DWORD)p[1] << 8)
         | ((DWORD)p[2] << 16)
         | ((DWORD)p[3] << 24);
}

static void Store32(BYTE* p, DWORD v) {
    p[0] = (BYTE)v;
    p[1] = (BYTE)(v >> 8);
    p[2] = (BYTE)(v >> 16);
    p[3] = (BYTE)(v >> 24);
}

static DWORD Rotl32(DWORD v, int n) {
    return (v << n) | (v >> (32 - n));
}

static void SecureWipe(void* p, SIZE_T n) {
    volatile BYTE* q = (volatile BYTE*)p;
    while (n--) *q++ = 0;
}

/* ==========================================================================
 *  ChaCha20
 * ========================================================================== */

#define QR(a, b, c, d)                    \
    do {                                  \
        a += b; d ^= a; d = Rotl32(d, 16);\
        c += d; b ^= c; b = Rotl32(b, 12);\
        a += b; d ^= a; d = Rotl32(d, 8); \
        c += d; b ^= c; b = Rotl32(b, 7); \
    } while (0)

static void ChaCha20Block(const BYTE key[32], const BYTE nonce[12],
                          DWORD counter, BYTE out[64]) {
    static const DWORD kSigma[4] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u
    };

    DWORD x[16];
    DWORD initial[16];

    x[0] = kSigma[0];
    x[1] = kSigma[1];
    x[2] = kSigma[2];
    x[3] = kSigma[3];
    for (int i = 0; i < 8; i++) x[4 + i] = Load32(key + i * 4);
    x[12] = counter;
    x[13] = Load32(nonce + 0);
    x[14] = Load32(nonce + 4);
    x[15] = Load32(nonce + 8);

    for (int i = 0; i < 16; i++) initial[i] = x[i];

    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }

    for (int i = 0; i < 16; i++) Store32(out + i * 4, x[i] + initial[i]);
    SecureWipe(x, sizeof(x));
    SecureWipe(initial, sizeof(initial));
}

/* ==========================================================================
 *  Poly1305 (5 x 26-bit limbs)
 * ========================================================================== */

typedef struct _POLY1305_CTX {
    DWORD r0, r1, r2, r3, r4;
    DWORD h0, h1, h2, h3, h4;
    DWORD pad0, pad1, pad2, pad3;
    BYTE  buf[16];
    SIZE_T buf_len;
} POLY1305_CTX;

static void Poly1305_Init(POLY1305_CTX* c, const BYTE key[32]) {
    c->r0 = (Load32(key + 0)) & POLY_MASK26;
    c->r1 = (Load32(key + 3) >> 2) & 0x3ffff03u;
    c->r2 = (Load32(key + 6) >> 4) & 0x3ffc0ffu;
    c->r3 = (Load32(key + 9) >> 6) & 0x3f03fffu;
    c->r4 = (Load32(key + 12) >> 8) & 0x00fffffu;

    c->h0 = c->h1 = c->h2 = c->h3 = c->h4 = 0;
    c->pad0 = Load32(key + 16);
    c->pad1 = Load32(key + 20);
    c->pad2 = Load32(key + 24);
    c->pad3 = Load32(key + 28);
    c->buf_len = 0;
}

static void Poly1305_Block(POLY1305_CTX* c, const BYTE block[16], BOOL full_block) {
    c->h0 += Load32(block + 0) & POLY_MASK26;
    c->h1 += (Load32(block + 3) >> 2) & POLY_MASK26;
    c->h2 += (Load32(block + 6) >> 4) & POLY_MASK26;
    c->h3 += (Load32(block + 9) >> 6) & POLY_MASK26;
    c->h4 += (Load32(block + 12) >> 8) | (full_block ? (1u << 24) : 0u);

    ULONGLONG d0 = (ULONGLONG)c->h0 * c->r0
                 + (ULONGLONG)c->h1 * (5u * c->r4)
                 + (ULONGLONG)c->h2 * (5u * c->r3)
                 + (ULONGLONG)c->h3 * (5u * c->r2)
                 + (ULONGLONG)c->h4 * (5u * c->r1);
    ULONGLONG d1 = (ULONGLONG)c->h0 * c->r1
                 + (ULONGLONG)c->h1 * c->r0
                 + (ULONGLONG)c->h2 * (5u * c->r4)
                 + (ULONGLONG)c->h3 * (5u * c->r3)
                 + (ULONGLONG)c->h4 * (5u * c->r2);
    ULONGLONG d2 = (ULONGLONG)c->h0 * c->r2
                 + (ULONGLONG)c->h1 * c->r1
                 + (ULONGLONG)c->h2 * c->r0
                 + (ULONGLONG)c->h3 * (5u * c->r4)
                 + (ULONGLONG)c->h4 * (5u * c->r3);
    ULONGLONG d3 = (ULONGLONG)c->h0 * c->r3
                 + (ULONGLONG)c->h1 * c->r2
                 + (ULONGLONG)c->h2 * c->r1
                 + (ULONGLONG)c->h3 * c->r0
                 + (ULONGLONG)c->h4 * (5u * c->r4);
    ULONGLONG d4 = (ULONGLONG)c->h0 * c->r4
                 + (ULONGLONG)c->h1 * c->r3
                 + (ULONGLONG)c->h2 * c->r2
                 + (ULONGLONG)c->h3 * c->r1
                 + (ULONGLONG)c->h4 * c->r0;

    DWORD carry = (DWORD)(d0 >> 26);
    c->h0 = (DWORD)d0 & POLY_MASK26;
    d1 += carry;
    carry = (DWORD)(d1 >> 26);
    c->h1 = (DWORD)d1 & POLY_MASK26;
    d2 += carry;
    carry = (DWORD)(d2 >> 26);
    c->h2 = (DWORD)d2 & POLY_MASK26;
    d3 += carry;
    carry = (DWORD)(d3 >> 26);
    c->h3 = (DWORD)d3 & POLY_MASK26;
    d4 += carry;
    carry = (DWORD)(d4 >> 26);
    c->h4 = (DWORD)d4 & POLY_MASK26;
    c->h0 += carry * 5u;
    carry = c->h0 >> 26;
    c->h0 &= POLY_MASK26;
    c->h1 += carry;
}

static void Poly1305_Update(POLY1305_CTX* c, const BYTE* data, SIZE_T len) {
    while (len > 0) {
        if (c->buf_len == 0 && len >= 16) {
            Poly1305_Block(c, data, TRUE);
            data += 16;
            len -= 16;
            continue;
        }

        SIZE_T take = 16 - c->buf_len;
        if (take > len) take = len;
        for (SIZE_T i = 0; i < take; i++) c->buf[c->buf_len + i] = data[i];
        c->buf_len += take;
        data += take;
        len -= take;

        if (c->buf_len == 16) {
            Poly1305_Block(c, c->buf, TRUE);
            c->buf_len = 0;
        }
    }
}

static void Poly1305_Final(POLY1305_CTX* c, BYTE tag[16]) {
    if (c->buf_len) {
        BYTE tmp[16];
        for (int i = 0; i < 16; i++) tmp[i] = 0;
        for (SIZE_T i = 0; i < c->buf_len; i++) tmp[i] = c->buf[i];
        tmp[c->buf_len] = 1;
        Poly1305_Block(c, tmp, FALSE);
    }

    DWORD h0 = c->h0, h1 = c->h1, h2 = c->h2, h3 = c->h3, h4 = c->h4;
    DWORD carry;

    carry = h1 >> 26; h1 &= POLY_MASK26; h2 += carry;
    carry = h2 >> 26; h2 &= POLY_MASK26; h3 += carry;
    carry = h3 >> 26; h3 &= POLY_MASK26; h4 += carry;
    carry = h4 >> 26; h4 &= POLY_MASK26; h0 += carry * 5u;
    carry = h0 >> 26; h0 &= POLY_MASK26; h1 += carry;

    DWORD g0 = h0 + 5u;
    carry = g0 >> 26; g0 &= POLY_MASK26;
    DWORD g1 = h1 + carry;
    carry = g1 >> 26; g1 &= POLY_MASK26;
    DWORD g2 = h2 + carry;
    carry = g2 >> 26; g2 &= POLY_MASK26;
    DWORD g3 = h3 + carry;
    carry = g3 >> 26; g3 &= POLY_MASK26;
    DWORD g4 = h4 + carry - (1u << 26);

    DWORD mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26));
    h1 = ((h1 >> 6) | (h2 << 20));
    h2 = ((h2 >> 12) | (h3 << 14));
    h3 = ((h3 >> 18) | (h4 << 8));

    ULONGLONG f = (ULONGLONG)h0 + c->pad0;
    h0 = (DWORD)f;
    f = (ULONGLONG)h1 + c->pad1 + (f >> 32);
    h1 = (DWORD)f;
    f = (ULONGLONG)h2 + c->pad2 + (f >> 32);
    h2 = (DWORD)f;
    f = (ULONGLONG)h3 + c->pad3 + (f >> 32);
    h3 = (DWORD)f;

    Store32(tag + 0, h0);
    Store32(tag + 4, h1);
    Store32(tag + 8, h2);
    Store32(tag + 12, h3);

    SecureWipe(c, sizeof(*c));
}

static void Store64LE(BYTE* p, ULONGLONG v) {
    for (int i = 0; i < 8; i++) p[i] = (BYTE)(v >> (i * 8));
}

static void PayloadAead_ComputeTag(const BYTE poly_key[32],
                                   const BYTE* aad, SIZE_T aad_len,
                                   const BYTE* ciphertext, SIZE_T ciphertext_len,
                                   BYTE tag[16]) {
    POLY1305_CTX ctx;
    BYTE pad[16];
    BYTE lengths[16];

    for (int i = 0; i < 16; i++) pad[i] = 0;
    Poly1305_Init(&ctx, poly_key);
    Poly1305_Update(&ctx, aad, aad_len);
    Poly1305_Update(&ctx, pad, (16u - (aad_len & 15u)) & 15u);
    Poly1305_Update(&ctx, ciphertext, ciphertext_len);
    Poly1305_Update(&ctx, pad, (16u - (ciphertext_len & 15u)) & 15u);

    Store64LE(lengths + 0, (ULONGLONG)aad_len);
    Store64LE(lengths + 8, (ULONGLONG)ciphertext_len);
    Poly1305_Update(&ctx, lengths, sizeof(lengths));
    Poly1305_Final(&ctx, tag);
}

/* ==========================================================================
 *  Public API
 * ========================================================================== */

BOOL PayloadAead_Seal(const BYTE key[32], const BYTE nonce[12],
                      const BYTE* aad, SIZE_T aadLen,
                      const BYTE* plaintext, SIZE_T plaintextLen,
                      BYTE* ciphertext, BYTE tag[16]) {
    BYTE poly_key[32];
    BYTE block[64];
    DWORD counter = 1;
    SIZE_T offset = 0;

    if (!key || !nonce || (!aad && aadLen) || (!plaintext && plaintextLen) ||
        (!ciphertext && plaintextLen) || !tag) {
        return FALSE;
    }

    ChaCha20Block(key, nonce, 0, block);
    for (int i = 0; i < 32; i++) poly_key[i] = block[i];

    while (offset < plaintextLen) {
        ChaCha20Block(key, nonce, counter, block);
        SIZE_T take = plaintextLen - offset;
        if (take > 64) take = 64;
        for (SIZE_T i = 0; i < take; i++)
            ciphertext[offset + i] = plaintext[offset + i] ^ block[i];
        offset += take;
        counter++;
    }

    PayloadAead_ComputeTag(poly_key, aad, aadLen, ciphertext, plaintextLen, tag);
    SecureWipe(poly_key, sizeof(poly_key));
    SecureWipe(block, sizeof(block));
    return TRUE;
}

BOOL PayloadAead_Open(const BYTE key[32], const BYTE nonce[12],
                      const BYTE* aad, SIZE_T aadLen,
                      const BYTE* ciphertext, SIZE_T ciphertextLen,
                      const BYTE tag[16], BYTE* plaintext) {
    BYTE poly_key[32];
    BYTE expected[16];
    BYTE block[64];
    DWORD counter = 1;
    SIZE_T offset = 0;
    BYTE diff = 0;

    if (!key || !nonce || (!aad && aadLen) || (!ciphertext && ciphertextLen) ||
        !tag || (!plaintext && ciphertextLen)) {
        return FALSE;
    }

    ChaCha20Block(key, nonce, 0, block);
    for (int i = 0; i < 32; i++) poly_key[i] = block[i];
    PayloadAead_ComputeTag(poly_key, aad, aadLen, ciphertext, ciphertextLen, expected);
    for (int i = 0; i < 16; i++) diff |= (BYTE)(expected[i] ^ tag[i]);
    SecureWipe(expected, sizeof(expected));
    SecureWipe(poly_key, sizeof(poly_key));

    if (diff != 0) {
        SecureWipe(block, sizeof(block));
        return FALSE;
    }

    while (offset < ciphertextLen) {
        ChaCha20Block(key, nonce, counter, block);
        SIZE_T take = ciphertextLen - offset;
        if (take > 64) take = 64;
        for (SIZE_T i = 0; i < take; i++)
            plaintext[offset + i] = ciphertext[offset + i] ^ block[i];
        offset += take;
        counter++;
    }

    SecureWipe(block, sizeof(block));
    return TRUE;
}
