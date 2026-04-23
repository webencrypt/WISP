#include "wisp_p_arith.h"
#include "ntt.h"
#include "mds_matrix.h"
#include "config.h"
#include <string.h>
#include <immintrin.h>

// =========================================================================
// Dense Cauchy MDS matrix multiply (retained for Poseidon benchmark)
// =========================================================================
void mds_multiply_avx2(int32_t *state) {
    __m256i v_new_state[8];
    for (int i = 0; i < 8; i++)
        v_new_state[i] = _mm256_setzero_si256();

    for (int j = 0; j < WISP_N; j++) {
        __m256i v_sj = _mm256_set1_epi32(state[j]);
        const int32_t *col_ptr = &MDS_MATRIX_COL_MAJOR[j * WISP_N];
        for (int i = 0; i < 8; i++) {
            __m256i v_mat = _mm256_load_si256((__m256i*)&col_ptr[i * 8]);
            __m256i v_prod = avx2_mod_mul(v_sj, v_mat);
            v_new_state[i] = avx2_mod_add(v_new_state[i], v_prod);
        }
    }

    for (int i = 0; i < 8; i++)
        _mm256_store_si256((__m256i*)&state[i * 8], v_new_state[i]);
}

// =========================================================================
// Walsh-Hadamard Butterfly Linear Layer
//
// 6 butterfly stages for N=64: stages 0-2 intra-register (AVX2 shuffles),
// stages 3-5 inter-register.
// Total: 384 mod-add/sub per invocation, ZERO multiplications.
// Branch number B = 34.
// =========================================================================
void butterfly_mix_avx2(int32_t *state) {
    __m256i v[8];
    for (int i = 0; i < 8; i++)
        v[i] = _mm256_load_si256((__m256i*)&state[i * 8]);

    /* Stage 0: stride=1 */
    for (int i = 0; i < 8; i++) {
        __m256i lo = _mm256_shuffle_epi32(v[i], 0xA0);
        __m256i hi = _mm256_shuffle_epi32(v[i], 0xF5);
        __m256i sum  = avx2_mod_add(lo, hi);
        __m256i diff = avx2_mod_sub(lo, hi);
        v[i] = _mm256_blend_epi32(sum, diff, 0xAA);
    }

    /* Stage 1: stride=2 */
    for (int i = 0; i < 8; i++) {
        __m256i lo = _mm256_shuffle_epi32(v[i], 0x44);
        __m256i hi = _mm256_shuffle_epi32(v[i], 0xEE);
        __m256i sum  = avx2_mod_add(lo, hi);
        __m256i diff = avx2_mod_sub(lo, hi);
        v[i] = _mm256_blend_epi32(sum, diff, 0xCC);
    }

    /* Stage 2: stride=4 */
    for (int i = 0; i < 8; i++) {
        __m256i lo = _mm256_permute2x128_si256(v[i], v[i], 0x00);
        __m256i hi = _mm256_permute2x128_si256(v[i], v[i], 0x11);
        __m256i sum  = avx2_mod_add(lo, hi);
        __m256i diff = avx2_mod_sub(lo, hi);
        v[i] = _mm256_blend_epi32(sum, diff, 0xF0);
    }

    /* Stage 3: stride=8 */
    for (int i = 0; i < 8; i += 2) {
        __m256i sum  = avx2_mod_add(v[i], v[i + 1]);
        __m256i diff = avx2_mod_sub(v[i], v[i + 1]);
        v[i]     = sum;
        v[i + 1] = diff;
    }

    /* Stage 4: stride=16 */
    for (int i = 0; i < 8; i += 4) {
        for (int k = 0; k < 2; k++) {
            __m256i sum  = avx2_mod_add(v[i + k], v[i + k + 2]);
            __m256i diff = avx2_mod_sub(v[i + k], v[i + k + 2]);
            v[i + k]     = sum;
            v[i + k + 2] = diff;
        }
    }

    /* Stage 5: stride=32 */
    for (int k = 0; k < 4; k++) {
        __m256i sum  = avx2_mod_add(v[k], v[k + 4]);
        __m256i diff = avx2_mod_sub(v[k], v[k + 4]);
        v[k]     = sum;
        v[k + 4] = diff;
    }

    for (int i = 0; i < 8; i++)
        _mm256_store_si256((__m256i*)&state[i * 8], v[i]);
}

// =========================================================================
// Core WISP-p permutation: cube-map S-box (x^3) + WH butterfly
// + word-level cyclic shift for symmetry breaking.
// Operates in Montgomery domain; caller handles domain conversion.
// =========================================================================
static void wisp_permutation(int32_t *state) {
    for (int r = 0; r < WISP_ROUNDS; r++) {
        for (int i = 0; i < WISP_N; i += 8) {
            __m256i vs = _mm256_load_si256((__m256i*)&state[i]);
            __m256i rc = _mm256_load_si256((__m256i*)&ROUND_CONSTANTS[r][i]);
            _mm256_store_si256((__m256i*)&state[i], avx2_mod_add(vs, rc));
        }

        batch_cube_avx2(state, WISP_N);
        butterfly_mix_avx2(state);

        int32_t tmp = state[0];
        memmove(state, state + 1, (WISP_N - 1) * sizeof(int32_t));
        state[WISP_N - 1] = tmp;
    }
}

void wisp_hash(const int32_t *input, int32_t *output) {
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, input, WISP_N * sizeof(int32_t));

    to_montgomery(state, WISP_N);
    wisp_permutation(state);
    from_montgomery(state, WISP_N);

    for (int i = 0; i < WISP_N; i++) {
        int64_t sum = (int64_t)state[i] + input[i];
        if (sum >= WISP_Q) sum -= WISP_Q;
        output[i] = (int32_t)sum;
    }
}

void wisp_sponge(const uint8_t *msg, size_t len, uint8_t *out_hash) {
    int32_t state[WISP_N] __attribute__((aligned(32))) = {0};
    const int RATE_INTS = 32;
    const int RATE_BYTES = RATE_INTS * 4;
    size_t processed = 0;

    while (processed < len) {
        int32_t block[WISP_N] = {0};
        size_t chunk = len - processed;
        if (chunk > (size_t)RATE_BYTES) chunk = RATE_BYTES;
        memcpy(block, msg + processed, chunk);

        if (chunk < (size_t)RATE_BYTES) {
            uint8_t *b_ptr = (uint8_t*)block;
            b_ptr[chunk] ^= 0x01;
            b_ptr[RATE_BYTES - 1] ^= 0x80;
        } else if (processed + chunk == len) {
            for (int i = 0; i < RATE_INTS; i++) {
                int32_t val = block[i] & 0x7FFFFFFF;
                if (val >= WISP_Q) val -= WISP_Q;
                val = mod_mul(val, MONT_R_SQUARED);
                state[i] = mod_add(state[i], val);
            }
            wisp_permutation(state);
            memset(block, 0, sizeof(block));
            uint8_t *b_ptr = (uint8_t*)block;
            b_ptr[0] ^= 0x01;
            b_ptr[RATE_BYTES - 1] ^= 0x80;
        }

        for (int i = 0; i < RATE_INTS; i++) {
            int32_t val = block[i] & 0x7FFFFFFF;
            if (val >= WISP_Q) val -= WISP_Q;
            val = mod_mul(val, MONT_R_SQUARED);
            state[i] = mod_add(state[i], val);
        }
        wisp_permutation(state);
        processed += chunk;
    }

    from_montgomery(state, WISP_N);
    memcpy(out_hash, state, 32);
}

// =========================================================================
// Legacy Cauchy-MDS variant (ablation benchmark only)
// =========================================================================
static void wisp_permutation_cauchy(int32_t *state) {
    for (int r = 0; r < WISP_ROUNDS_CAUCHY; r++) {
        for (int i = 0; i < WISP_N; i += 8) {
            __m256i v_state = _mm256_load_si256((__m256i*)&state[i]);
            __m256i v_rc = _mm256_load_si256((__m256i*)&ROUND_CONSTANTS[r][i]);
            v_state = avx2_mod_add(v_state, v_rc);
            v_state = avx2_mod_inv(v_state);
            _mm256_store_si256((__m256i*)&state[i], v_state);
        }
        mds_multiply_avx2(state);
    }
}

void wisp_hash_cauchy(const int32_t *input, int32_t *output) {
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, input, WISP_N * sizeof(int32_t));

    to_montgomery(state, WISP_N);
    wisp_permutation_cauchy(state);
    from_montgomery(state, WISP_N);

    for (int i = 0; i < WISP_N; i++) {
        int64_t sum = (int64_t)state[i] + input[i];
        if (sum >= WISP_Q) sum -= WISP_Q;
        output[i] = (int32_t)sum;
    }
}
