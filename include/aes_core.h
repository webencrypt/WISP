#ifndef AES_CORE_H
#define AES_CORE_H

#include <stdint.h>
#include <wmmintrin.h>

// Fixed round keys for AES-based hash/GGM (initialized lazily via aes_global_init)
extern __m128i WISP_FIXED_KEYS[11];

void aes_global_init(void);
void AES_128_Key_Expansion(const uint8_t *userkey, __m128i *key_schedule);

// 8-way parallel AES round macros for pipelined throughput
#define AES_ENC_8(m0, m1, m2, m3, m4, m5, m6, m7, k) \
    m0 = _mm_aesenc_si128(m0, k); \
    m1 = _mm_aesenc_si128(m1, k); \
    m2 = _mm_aesenc_si128(m2, k); \
    m3 = _mm_aesenc_si128(m3, k); \
    m4 = _mm_aesenc_si128(m4, k); \
    m5 = _mm_aesenc_si128(m5, k); \
    m6 = _mm_aesenc_si128(m6, k); \
    m7 = _mm_aesenc_si128(m7, k);

// Final round uses full aesenc (not aesenclast) for the fixed-key PRG
// construction, which computes a stronger permutation than standard AES.
#define AES_ENC_FINAL_8(m0, m1, m2, m3, m4, m5, m6, m7, k) \
    m0 = _mm_aesenc_si128(m0, k); \
    m1 = _mm_aesenc_si128(m1, k); \
    m2 = _mm_aesenc_si128(m2, k); \
    m3 = _mm_aesenc_si128(m3, k); \
    m4 = _mm_aesenc_si128(m4, k); \
    m5 = _mm_aesenc_si128(m5, k); \
    m6 = _mm_aesenc_si128(m6, k); \
    m7 = _mm_aesenc_si128(m7, k);

#endif // AES_CORE_H