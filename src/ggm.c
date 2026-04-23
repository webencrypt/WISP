#include "ggm.h"
#include "aes_core.h"
#include "config.h"
#include <wmmintrin.h>
#include <string.h>
#include <stdint.h>

void ggm_expand_all(const uint8_t *root_seed, uint8_t *leaves) {
    aes_global_init();

    __attribute__((aligned(16))) uint8_t buf1[TREE_BUF_SIZE];
    __attribute__((aligned(16))) uint8_t buf2[TREE_BUF_SIZE];

    uint8_t *curr = buf1;
    uint8_t *next = buf2;

    memcpy(curr, root_seed, SEED_BYTES);
    int num_nodes = 1;

    // Domain separation: left child = AES(key, parent), right = AES(key, parent ^ 1)
    __m128i ONE = _mm_set_epi32(0,0,0,1);

    for (int d = 0; d < TREE_DEPTH; d++) {
        int i = 0;

        // 8-way parallel expansion: process 4 parents -> 8 children
        for (; i <= num_nodes - 4; i += 4) {
            __m128i p0 = _mm_load_si128((__m128i*)(curr + i*16));
            __m128i p1 = _mm_load_si128((__m128i*)(curr + (i+1)*16));
            __m128i p2 = _mm_load_si128((__m128i*)(curr + (i+2)*16));
            __m128i p3 = _mm_load_si128((__m128i*)(curr + (i+3)*16));

            __m128i l0 = p0, l1 = p1, l2 = p2, l3 = p3;
            __m128i r0 = _mm_xor_si128(p0, ONE);
            __m128i r1 = _mm_xor_si128(p1, ONE);
            __m128i r2 = _mm_xor_si128(p2, ONE);
            __m128i r3 = _mm_xor_si128(p3, ONE);

            l0 = _mm_xor_si128(l0, WISP_FIXED_KEYS[0]); r0 = _mm_xor_si128(r0, WISP_FIXED_KEYS[0]);
            l1 = _mm_xor_si128(l1, WISP_FIXED_KEYS[0]); r1 = _mm_xor_si128(r1, WISP_FIXED_KEYS[0]);
            l2 = _mm_xor_si128(l2, WISP_FIXED_KEYS[0]); r2 = _mm_xor_si128(r2, WISP_FIXED_KEYS[0]);
            l3 = _mm_xor_si128(l3, WISP_FIXED_KEYS[0]); r3 = _mm_xor_si128(r3, WISP_FIXED_KEYS[0]);

            for(int r=1; r<10; r++) {
                AES_ENC_8(l0, r0, l1, r1, l2, r2, l3, r3, WISP_FIXED_KEYS[r]);
            }

            AES_ENC_FINAL_8(l0, r0, l1, r1, l2, r2, l3, r3, WISP_FIXED_KEYS[10]);

            _mm_store_si128((__m128i*)(next + (2*i)*16), l0);
            _mm_store_si128((__m128i*)(next + (2*i+1)*16), r0);
            _mm_store_si128((__m128i*)(next + (2*i+2)*16), l1);
            _mm_store_si128((__m128i*)(next + (2*i+3)*16), r1);
            _mm_store_si128((__m128i*)(next + (2*i+4)*16), l2);
            _mm_store_si128((__m128i*)(next + (2*i+5)*16), r2);
            _mm_store_si128((__m128i*)(next + (2*i+6)*16), l3);
            _mm_store_si128((__m128i*)(next + (2*i+7)*16), r3);
        }

        // Tail case for remaining nodes
        for (; i < num_nodes; i++) {
            __m128i p = _mm_load_si128((__m128i*)(curr + i*16));

            __m128i l = _mm_xor_si128(p, WISP_FIXED_KEYS[0]);
            __m128i r = _mm_xor_si128(_mm_xor_si128(p, ONE), WISP_FIXED_KEYS[0]);

            for(int r_idx=1; r_idx<10; r_idx++) {
                l = _mm_aesenc_si128(l, WISP_FIXED_KEYS[r_idx]);
                r = _mm_aesenc_si128(r, WISP_FIXED_KEYS[r_idx]);
            }

            l = _mm_aesenc_si128(l, WISP_FIXED_KEYS[10]);
            r = _mm_aesenc_si128(r, WISP_FIXED_KEYS[10]);

            _mm_store_si128((__m128i*)(next + (2*i)*16), l);
            _mm_store_si128((__m128i*)(next + (2*i+1)*16), r);
        }

        uint8_t *tmp = curr; curr = next; next = tmp;
        num_nodes *= 2;
    }

    memcpy(leaves, curr, MPC_PARTIES * SEED_BYTES);
}