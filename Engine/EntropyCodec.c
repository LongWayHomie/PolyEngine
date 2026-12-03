#include "EntropyCodec.h"

/* Candidate symbol pool: a-z, 0-9 and space (37 symbols). A 16-letter-only
 * alphabet is per-build unique but still a signature: every sample would be a
 * wall of lowercase letters with a perfectly uniform frequency and no
 * whitespace. Digits and the space make the shaped resource read as ordinary
 * text/config data. The pool is materialised on the stack — a static table
 * would sit in .rdata as the literal "abcdefghijklmnopqrstuvwxyz0123456789 "
 * in every build, the same kind of anchor we are removing. */
#define POOL_SIZE       37

/* 24 symbols because 24 * 24 = 576 >= 256: every byte maps to exactly one
 * symbol pair with no rejection loop, so the encoded size stays exactly 2x the
 * decoded size (the v2 footer keeps the plaintext lengths, Stub derives the
 * physical footprint as 2x that size — that invariant must not move). */
#define ALPHA_SIZE      24

/* Symbols actually written to the caller's buffer. Both call sites size it 16
 * bytes, so only the first 16 travel; EntropyExpand rebuilds the last 8 from
 * them, deterministically and identically on both sides. */
#define ALPHA_SEED_LEN  16

static void EntropyFillPool(BYTE* pool) {
    int i;

    for (i = 0; i < 26; i++) pool[i]      = (BYTE)('a' + i);
    for (i = 0; i < 10; i++) pool[26 + i] = (BYTE)('0' + i);
    pool[POOL_SIZE - 1] = (BYTE)' ';
}

/* Grow the 16 seeded symbols into the full 24-symbol alphabet: the remaining 8
 * are drawn from the pool symbols not already taken, via partial Fisher-Yates
 * seeded by the 16 bytes themselves. Pure integer math — Builder (CRT) and
 * Stub (/O1, CRT-free) run the same path and agree bit for bit. */
static void EntropyExpand(const BYTE* seed, BYTE* alphabet) {
    BYTE   pool[POOL_SIZE];
    BYTE   rest[POOL_SIZE];
    UINT64 state = 0x9E3779B97F4A7C15ULL;
    int    i, k, n = 0;

    EntropyFillPool(pool);

    for (k = 0; k < ALPHA_SEED_LEN; k++) {
        alphabet[k] = seed[k];
        state = (state ^ seed[k]) * 0x9E3779B97F4A7C15ULL;
    }
    if (state == 0) state = 0x9E3779B97F4A7C15ULL; /* xorshift sticks at zero */

    /* Untaken pool symbols: 37 - 16 = 21 candidates for 8 slots. */
    for (i = 0; i < POOL_SIZE; i++) {
        int used = 0;

        for (k = 0; k < ALPHA_SEED_LEN; k++) {
            if (seed[k] == pool[i]) { used = 1; break; }
        }
        if (!used) rest[n++] = pool[i];
    }

    for (k = 0; k < ALPHA_SIZE - ALPHA_SEED_LEN; k++) {
        DWORD j;
        BYTE  tmp;

        if (k >= n) { alphabet[ALPHA_SEED_LEN + k] = (BYTE)' '; continue; }

        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;

        j = (DWORD)k + (DWORD)(state % (UINT64)(n - k));
        tmp = rest[k]; rest[k] = rest[j]; rest[j] = tmp;
        alphabet[ALPHA_SEED_LEN + k] = rest[k];
    }
}

void EntropyDeriveAlphabet(const BYTE* key_seed, BYTE* outAlphabet) {
    BYTE   pool[POOL_SIZE];
    UINT64 lo = 0, hi = 0, state;
    int    i;

    EntropyFillPool(pool);

    /* Fold the 128-bit salt into a 64-bit PRNG state (LE loads — both Builder
     * and Stub run on x64 Windows, so this is deterministic across the two). */
    for (i = 0; i < 8; i++) {
        lo |= (UINT64)key_seed[i]     << (i * 8);
        hi |= (UINT64)key_seed[8 + i] << (i * 8);
    }
    state = lo ^ (hi * 0x9E3779B97F4A7C15ULL);
    if (state == 0) state = 0x9E3779B97F4A7C15ULL; /* xorshift sticks at zero */

    /* Partial Fisher-Yates: the first 16 draws of a shuffled 37-symbol pool. */
    for (i = 0; i < ALPHA_SEED_LEN; i++) {
        DWORD j;
        BYTE  tmp;

        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;

        j = (DWORD)i + (DWORD)(state % (UINT64)(POOL_SIZE - i));
        tmp = pool[i]; pool[i] = pool[j]; pool[j] = tmp;
        outAlphabet[i] = pool[i];
    }
}

void EntropyEncode(const BYTE* in, DWORD inLen, BYTE* out, const BYTE* alphabet) {
    BYTE  full[ALPHA_SIZE];
    DWORD i;

    EntropyExpand(alphabet, full);

    for (i = 0; i < inLen; i++) {
        /* b in 0..255 -> quotient b/24 (0..10) then remainder b%24 (0..23);
         * both are < 24 for every byte, hence no rejection loop. */
        out[i * 2]     = full[in[i] / ALPHA_SIZE];
        out[i * 2 + 1] = full[in[i] % ALPHA_SIZE];
    }
}

void EntropyDecode(BYTE* out, const BYTE* in, DWORD outLen, const BYTE* alphabet) {
    BYTE  full[ALPHA_SIZE];
    BYTE  rev[256];
    DWORD i;
    int   k;

    EntropyExpand(alphabet, full);

    for (k = 0; k < 256; k++) rev[k] = 0xFF; /* 0xFF = byte is not a symbol */
    for (k = 0; k < ALPHA_SIZE; k++) rev[full[k]] = (BYTE)k;

    for (i = 0; i < outLen; i++) {
        DWORD b = (DWORD)rev[in[i * 2]] * ALPHA_SIZE + (DWORD)rev[in[i * 2 + 1]];

        /* 24 * 24 = 576 pairs, only 0..255 are valid encodings; a corrupt or
         * foreign input byte leaves the output byte zeroed instead of wrapping. */
        out[i] = (b <= 0xFF) ? (BYTE)b : (BYTE)0;
    }
}
