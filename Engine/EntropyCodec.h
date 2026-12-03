#ifndef ENTROPY_CODEC_H
#define ENTROPY_CODEC_H

#include <Windows.h>

/*
 * ==========================================================================
 *  ENTROPY CODEC — byte-to-two-symbol entropy shaping for the .rsrc payload blob
 *
 *  CZYM:  Each byte is split into quotient and remainder mod 24; both indices
 *         are mapped to symbols of a 24-symbol alphabet drawn from a 37-symbol
 *         pool (a-z, 0-9, space).  Encoded size = 2x decoded size.
 *
 *  DLACZEGO: A raw AEAD/encrypted blob sits at ~7.99 bits/byte — the classic
 *         "high-entropy resource" heuristic every static scanner flags.
 *         After shaping, the resource uses the 24-symbol text alphabet, but
 *         it is not a proven entropy reduction: the combined histogram is
 *         ~4.35 bits/symbol and the positional mean is ~4.02.  The pool carries
 *         digits and space so the result is not a uniform wall of lowercase
 *         letters, but the legal-pair structure remains a fingerprint.
 *
 *         The alphabet is NOT a compile-time constant: a fixed 24-symbol
 *         set would be a cross-sample fingerprint — one charset regex
 *         retro-hunt would match every build ever made.  EntropyDeriveAlphabet
 *         draws a per-build subset from the pool, seeded by the first 16 bytes
 *         of v2 key material, so each build carries a different charset.
 *
 *  JAK:    Builder runs EntropyEncode after the two v2 AEAD records; the v2
 *         footer keeps plaintext lengths, so Stub derives the encoded footprint
 *         and runs EntropyDecode before opening the records. Both sides call
 *         EntropyDeriveAlphabet with the same key material first — the derivation
 *         folds the 128-bit seed into a 64-bit xorshift64 state. 24 symbols keep
 *         24*24 >= 256, so two symbols per byte always suffice and the 2x
 *         invariant holds without a rejection loop.
 * ==========================================================================
 */

#ifdef __cplusplus
extern "C" {
#endif

/* key_seed: first 16 bytes of v2 key material.  outAlphabet: caller buffer,
 * 16 bytes — the first 16 of the 24 symbols; the remaining 8 are expanded
 * deterministically inside the codec (see EntropyExpand). */
void EntropyDeriveAlphabet(const BYTE* key_seed, BYTE* outAlphabet);

/* in: decoded bytes, inLen bytes.  out: caller buffer of inLen*2 bytes.
 * alphabet: 16 seeded symbols from EntropyDeriveAlphabet. */
void EntropyEncode(const BYTE* in, DWORD inLen, BYTE* out, const BYTE* alphabet);

/* in: encoded bytes (outLen*2).  out: caller buffer of outLen decoded bytes.
 * alphabet: 16 seeded symbols from EntropyDeriveAlphabet. */
void EntropyDecode(BYTE* out, const BYTE* in, DWORD outLen, const BYTE* alphabet);

#ifdef __cplusplus
}
#endif

#endif /* ENTROPY_CODEC_H */
