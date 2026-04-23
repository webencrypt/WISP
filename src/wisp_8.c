#include "wisp_8.h"
#include <string.h>
#include <immintrin.h>

static __m128i wisp8_round_keys[WISP8_ROUNDS];
static int wisp8_initialized = 0;

void wisp8_init(void) {
    if (wisp8_initialized) return;
    static const uint8_t seed[16] = {
        'W','I','S','P','8','H','a','l','f','S','t','a','t','e','!',0
    };
    __m128i k = _mm_loadu_si128((const __m128i*)seed);
    for (int i = 0; i < WISP8_ROUNDS; i++) {
        wisp8_round_keys[i] = k;
        k = _mm_aesenc_si128(k, _mm_set1_epi32(i + 1));
    }
    wisp8_initialized = 1;
}

// =========================================================================
// Half-State SPN: S-box on lanes 0,1 (32 bytes), constant inject on 2,3.
// 4 rounds x 32 S-boxes = 128 total (36% fewer than AES-128's 200).
// =========================================================================
void wisp8_permute(uint8_t state[WISP8_STATE_BYTES]) {
    wisp8_init();

    __m128i v[4];
    for (int i = 0; i < 4; i++)
        v[i] = _mm_loadu_si128((__m128i*)&state[i * 16]);

    for (int r = 0; r < WISP8_ROUNDS; r++) {
        v[0] = _mm_aesenc_si128(v[0], wisp8_round_keys[r]);
        v[1] = _mm_aesenc_si128(v[1], wisp8_round_keys[r]);
        v[2] = _mm_xor_si128(v[2], wisp8_round_keys[r]);
        v[3] = _mm_xor_si128(v[3], wisp8_round_keys[r]);

        __m128i t0 = _mm_xor_si128(v[0], v[2]);
        __m128i t1 = _mm_xor_si128(v[1], v[3]);
        v[2] = _mm_xor_si128(v[0], t1);
        v[3] = _mm_xor_si128(v[1], t0);
        v[0] = t0;
        v[1] = t1;
    }

    for (int i = 0; i < 4; i++)
        _mm_storeu_si128((__m128i*)&state[i * 16], v[i]);
}

void wisp8_hash(const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
    uint8_t state[WISP8_STATE_BYTES];
    memset(state, 0, WISP8_STATE_BYTES);
    const size_t rate = WISP8_STATE_BYTES / 2;
    size_t offset = 0;

    while (offset + rate <= msg_len) {
        for (size_t i = 0; i < rate; i++)
            state[i] ^= msg[offset + i];
        wisp8_permute(state);
        offset += rate;
    }

    uint8_t block[32];
    memset(block, 0, rate);
    size_t remaining = msg_len - offset;
    if (remaining > 0)
        memcpy(block, msg + offset, remaining);
    block[remaining] = 0x01;
    block[rate - 1] |= 0x80;

    for (size_t i = 0; i < rate; i++)
        state[i] ^= block[i];
    wisp8_permute(state);

    memcpy(out, state, 32);
}

// =========================================================================
// Legacy Full-SPN variant (ablation benchmark only)
// All 4 lanes get AES S-box, R=4, 256 total S-boxes.
// =========================================================================
#define WISP8_FULL_ROUNDS 4

static __m128i wisp8_full_keys[WISP8_FULL_ROUNDS];
static int wisp8_full_init_done = 0;

static void wisp8_init_full(void) {
    if (wisp8_full_init_done) return;
    static const uint8_t seed[16] = {
        'W','I','S','P','8','R','o','u','n','d','K','e','y','!','!',0
    };
    __m128i k = _mm_loadu_si128((const __m128i*)seed);
    for (int i = 0; i < WISP8_FULL_ROUNDS; i++) {
        wisp8_full_keys[i] = k;
        k = _mm_aesenc_si128(k, _mm_set1_epi32(i + 1));
    }
    wisp8_full_init_done = 1;
}

void wisp8_permute_full(uint8_t state[WISP8_STATE_BYTES]) {
    wisp8_init_full();

    __m128i v[4];
    for (int i = 0; i < 4; i++)
        v[i] = _mm_loadu_si128((__m128i*)&state[i * 16]);

    for (int r = 0; r < WISP8_FULL_ROUNDS; r++) {
        for (int i = 0; i < 4; i++)
            v[i] = _mm_aesenc_si128(v[i], wisp8_full_keys[r]);

        __m128i t0 = _mm_xor_si128(v[0], v[2]);
        __m128i t1 = _mm_xor_si128(v[1], v[3]);
        v[2] = _mm_xor_si128(v[0], t1);
        v[3] = _mm_xor_si128(v[1], t0);
        v[0] = t0;
        v[1] = t1;
    }

    for (int i = 0; i < 4; i++)
        _mm_storeu_si128((__m128i*)&state[i * 16], v[i]);
}
