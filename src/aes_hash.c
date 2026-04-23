#include "aes_hash.h"
#include "aes_core.h"
#include <wmmintrin.h>
#include <string.h>
#include <stdint.h>

// AES-NI permutation: 10 rounds with Davies-Meyer feedforward
static inline __m128i aes_permute(__m128i state) {
    __m128i tmp = state;
    for(int i=0; i<5; ++i) {
        tmp = _mm_aesenc_si128(tmp, WISP_FIXED_KEYS[i*2]);
        tmp = _mm_aesenc_si128(tmp, WISP_FIXED_KEYS[i*2+1]);
    }
    return _mm_xor_si128(tmp, state);
}

// Sponge construction: Rate = 128 bits, Capacity = 128 bits
void aes_hash(const uint8_t *data, size_t len, uint8_t *out) {
    aes_global_init();

    __m128i state_r = _mm_setzero_si128();
    __m128i state_c = _mm_setzero_si128();

    // Absorb phase
    size_t processed = 0;
    while (processed < len) {
        __m128i block = _mm_setzero_si128();
        size_t to_copy = (len - processed < 16) ? (len - processed) : 16;
        memcpy(&block, data + processed, to_copy);

        state_r = _mm_xor_si128(state_r, block);

        state_r = aes_permute(state_r);
        state_c = aes_permute(state_c);
        state_c = _mm_xor_si128(state_c, state_r);

        processed += 16;
    }

    // Squeeze phase: extract 256 bits over two permutation rounds
    state_r = aes_permute(state_r);
    state_c = aes_permute(state_c);
    state_c = _mm_xor_si128(state_c, state_r);
    _mm_storeu_si128((__m128i*)out, state_r);

    state_r = aes_permute(state_r);
    state_c = aes_permute(state_c);
    state_c = _mm_xor_si128(state_c, state_r);
    _mm_storeu_si128((__m128i*)(out + 16), state_r);
}