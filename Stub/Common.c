#include "Common.h"

volatile DWORD g_OpsecDiag = 0;

/* 
 * =========================================================================
 *  Custom CRT functions
 * =========================================================================
 */

#pragma intrinsic(memset)
#pragma function(memset)
void* __cdecl memset(void* pTarget, int value, size_t cbTarget) {
    unsigned char* p = (unsigned char*)pTarget;
    while (cbTarget-- > 0) {
        *p++ = (unsigned char)value;
    }
    return pTarget;
}

#pragma intrinsic(memcpy)
#pragma function(memcpy)
void* __cdecl memcpy(void* dest, const void* src, size_t count) {
    char* char_dest = (char*)dest;
    char* char_src = (char*)src;
    while (count--) {
        *char_dest++ = *char_src++;
    }
    return dest;
}

void* __cdecl custom_memset(void* pTarget, int value, size_t cbTarget) {
    return memset(pTarget, value, cbTarget);
}

void* __cdecl custom_memcpy(void* dest, const void* src, size_t count) {
    return memcpy(dest, src, count);
}

int __cdecl custom_memcmp(const void* p1, const void* p2, size_t count) {
    const unsigned char* a = (const unsigned char*)p1;
    const unsigned char* b = (const unsigned char*)p2;
    while (count--) {
        if (*a != *b) return (int)*a - (int)*b;
        a++; b++;
    }
    return 0;
}

/* 
 * =========================================================================
 *  String functions
 * =========================================================================
 */

SIZE_T custom_strlen(const char* str) {
    SIZE_T len = 0;
    while (str[len]) len++;
    return len;
}

SIZE_T custom_wcslen(const wchar_t* str) {
    SIZE_T len = 0;
    while (str[len]) len++;
    return len;
}

int custom_wcsicmp(const wchar_t* s1, const wchar_t* s2) {
    wchar_t c1, c2;
    do {
        c1 = *s1++;
        c2 = *s2++;
        if (c1 >= L'A' && c1 <= L'Z') c1 += L'a' - L'A';
        if (c2 >= L'A' && c2 <= L'Z') c2 += L'a' - L'A';
        if (c1 != c2) return (int)(c1 - c2);
    } while (c1);
    return 0;
}

int custom_strcmp(const char* s1, const char* s2) {
    while (*s1 && (*s1 == *s2)) {
        s1++;
        s2++;
    }
    return *(const unsigned char*)s1 - *(const unsigned char*)s2;
}

/* XOR-0x5A encoded prefixes ("api-ms-win-", "ext-ms-"). */
static const BYTE kApiSetPrefixEnc[] = {
    0x3B,0x2A,0x33,0x77,0x37,0x29,0x77,0x2D,0x33,0x34,0x77
};
static const BYTE kExtMsPrefixEnc[] = {
    0x3F,0x22,0x2E,0x77,0x37,0x29,0x77
};

BOOL custom_is_api_set(const char* name) {
    SIZE_T len = custom_strlen(name);
    char prefix[11];

    if (len >= sizeof(kApiSetPrefixEnc)) {
        for (int i = 0; i < (int)sizeof(kApiSetPrefixEnc); i++)
            prefix[i] = (char)(kApiSetPrefixEnc[i] ^ 0x5A);
        if (custom_memcmp(name, prefix, sizeof(kApiSetPrefixEnc)) == 0) return TRUE;
    }
    if (len >= sizeof(kExtMsPrefixEnc)) {
        for (int i = 0; i < (int)sizeof(kExtMsPrefixEnc); i++)
            prefix[i] = (char)(kExtMsPrefixEnc[i] ^ 0x5A);
        if (custom_memcmp(name, prefix, sizeof(kExtMsPrefixEnc)) == 0) return TRUE;
    }
    return FALSE;
}

/* 
 * =========================================================================
 *  Simple PRNG (XORshift) replacing functions from <stdlib.h>.
 * =========================================================================
 */

static unsigned int g_rand_state = 0;

/* Xorshift sticks at zero, so an unseeded state must come from runtime entropy
 * — TSC mixed with the ASLR-randomised address of the state itself. A fixed
 * constant fallback was byte-identical in every build (a binary anchor). */
static unsigned int RuntimeSeed(void) {
    unsigned __int64 mix = __rdtsc() ^ (unsigned __int64)(ULONG_PTR)&g_rand_state;
    return (unsigned int)(mix ^ (mix >> 32)) | 1u;
}

void custom_srand(unsigned int seed) {
    g_rand_state = seed;
}

int custom_rand(void) {
    if (g_rand_state == 0) {
        g_rand_state = RuntimeSeed();
    }
    g_rand_state ^= g_rand_state << 13;
    g_rand_state ^= g_rand_state >> 17;
    g_rand_state ^= g_rand_state << 5;
    return (int)(g_rand_state & 0x7FFFFFFF);
}
