#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "wisp_p_arith.h"
#include "ntt.h"
#include "mds_matrix.h"
#include "config.h"

// =========================================================================
// Poseidon Reference: Dense MDS (Ablation Baseline)
//
// Uses x^5 S-box with R_f=8 full + R_p=40 partial rounds.
// ALL rounds (including partial) use the full 64x64 dense MDS.
// This is intentionally NOT how optimized Poseidon works — it serves
// as a controlled ablation isolating the impact of round depth on
// non-linear layer latency (same linear kernel as WISP).
// =========================================================================
static inline int32_t mod_pow5(int32_t x) {
    int64_t x2 = mod_mul(x, x);
    int64_t x4 = mod_mul(x2, x2);
    return mod_mul(x4, x);
}

static void poseidon_hash_dense(const int32_t *input, int32_t *output) {
    int R_f = 8;
    int R_p = 40;
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, input, WISP_N * sizeof(int32_t));

    for (int r = 0; r < R_f / 2; r++) {
        for (int i = 0; i < WISP_N; i++) {
            state[i] = mod_add(state[i], r * WISP_N + i + 1);
            state[i] = mod_pow5(state[i]);
        }
        mds_multiply_avx2(state);
    }

    for (int r = 0; r < R_p; r++) {
        state[0] = mod_add(state[0], (R_f/2 + r) + 1);
        state[0] = mod_pow5(state[0]);
        mds_multiply_avx2(state);
    }

    for (int r = 0; r < R_f / 2; r++) {
        for (int i = 0; i < WISP_N; i++) {
            state[i] = mod_add(state[i], (R_f/2 + R_p + r) * WISP_N + i + 1);
            state[i] = mod_pow5(state[i]);
        }
        mds_multiply_avx2(state);
    }

    memcpy(output, state, WISP_N * sizeof(int32_t));
}

// =========================================================================
// Poseidon Reference: Sparse MDS (Optimized Baseline)
//
// Partial rounds use O(N) sparse MDS instead of O(N^2) dense MDS.
// This faithfully models how production Poseidon implementations work.
//
// Sparse MDS structure (standard Hades partial round optimization):
//   new[0] = dot(first_row_of_M, state)       -- O(N) multiply-add
//   new[j] = state[j] + first_col[j] * s0     -- O(N) multiply-add
//
// Vectors derived from the existing Cauchy MDS matrix.
// =========================================================================
static int32_t SPARSE_W[WISP_N] __attribute__((aligned(32)));
static int32_t SPARSE_V[WISP_N] __attribute__((aligned(32)));
static int sparse_init_done = 0;

static void init_sparse_vectors(void) {
    if (sparse_init_done) return;
    for (int j = 0; j < WISP_N; j++) {
        SPARSE_W[j] = MDS_MATRIX_COL_MAJOR[j * WISP_N];  // M[0][j]
        SPARSE_V[j] = MDS_MATRIX_COL_MAJOR[j];            // M[j][0]
    }
    sparse_init_done = 1;
}

static void sparse_mds_multiply(int32_t *state) {
    int32_t s0_old = state[0];

    /* new[0] = dot(SPARSE_W, state) — AVX2 vectorized */
    __m256i acc = _mm256_setzero_si256();
    for (int j = 0; j < WISP_N; j += 8) {
        __m256i vw = _mm256_load_si256((__m256i*)&SPARSE_W[j]);
        __m256i vs = _mm256_load_si256((__m256i*)&state[j]);
        acc = avx2_mod_add(acc, avx2_mod_mul(vw, vs));
    }
    int32_t tmp[8] __attribute__((aligned(32)));
    _mm256_store_si256((__m256i*)tmp, acc);
    int32_t new_s0 = tmp[0];
    for (int k = 1; k < 8; k++)
        new_s0 = mod_add(new_s0, tmp[k]);

    /* new[j] = state[j] + SPARSE_V[j] * s0_old  for all j */
    __m256i v_s0 = _mm256_set1_epi32(s0_old);
    for (int j = 0; j < WISP_N; j += 8) {
        __m256i vs = _mm256_load_si256((__m256i*)&state[j]);
        __m256i vv = _mm256_load_si256((__m256i*)&SPARSE_V[j]);
        vs = avx2_mod_add(vs, avx2_mod_mul(vv, v_s0));
        _mm256_store_si256((__m256i*)&state[j], vs);
    }
    state[0] = new_s0;
}

static void poseidon_hash_optimized(const int32_t *input, int32_t *output) {
    init_sparse_vectors();
    int R_f = 8;
    int R_p = 40;
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, input, WISP_N * sizeof(int32_t));

    /* Full rounds — first half (dense MDS) */
    for (int r = 0; r < R_f / 2; r++) {
        for (int i = 0; i < WISP_N; i++) {
            state[i] = mod_add(state[i], r * WISP_N + i + 1);
            state[i] = mod_pow5(state[i]);
        }
        mds_multiply_avx2(state);
    }

    /* Partial rounds (S-box on state[0] only, SPARSE MDS) */
    for (int r = 0; r < R_p; r++) {
        state[0] = mod_add(state[0], (R_f/2 + r) + 1);
        state[0] = mod_pow5(state[0]);
        sparse_mds_multiply(state);
    }

    /* Full rounds — second half (dense MDS) */
    for (int r = 0; r < R_f / 2; r++) {
        for (int i = 0; i < WISP_N; i++) {
            state[i] = mod_add(state[i], (R_f/2 + R_p + r) * WISP_N + i + 1);
            state[i] = mod_pow5(state[i]);
        }
        mds_multiply_avx2(state);
    }

    memcpy(output, state, WISP_N * sizeof(int32_t));
}

// =========================================================================
// Anemoi Reference: Flystel S-box (adapted to F_p, same field as WISP)
//
// Anemoi (Bouvier et al., CRYPTO 2023) uses the Flystel open-butterfly
// S-box with power map x^alpha. For our field p = 15*2^27+1:
//   alpha = 7 (gcd(7, p-1) = 1), x^7 via x->x^2->x^4->x^4*x^2*x
//   beta  = 3 (quadratic residue generator)
//
// Flystel on pair (x,y):
//   t = y - beta * x^2
//   u = x - Q(t)        where Q(z) = z^alpha
//   v = t - Q(u)
//   output: (u, v)
//
// N=64 state = 32 Flystel pairs, 12 full rounds + dense MDS.
// This models Anemoi at comparable state width on the same field.
// =========================================================================
#define ANEMOI_ROUNDS 12
#define ANEMOI_ALPHA  7
#define ANEMOI_BETA   3

static inline int32_t mod_pow7(int32_t x) {
    int64_t x2 = mod_mul(x, x);
    int64_t x4 = mod_mul(x2, x2);
    return mod_mul(mod_mul(x4, x2), x);
}

static void anemoi_hash(const int32_t *input, int32_t *output) {
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, input, WISP_N * sizeof(int32_t));

    for (int r = 0; r < ANEMOI_ROUNDS; r++) {
        for (int i = 0; i < WISP_N; i++)
            state[i] = mod_add(state[i], (r * WISP_N + i + 1) % WISP_Q);

        for (int i = 0; i < WISP_N; i += 2) {
            int32_t x = state[i], y = state[i + 1];
            int32_t x2 = mod_mul(x, x);
            int32_t bx2 = mod_mul(ANEMOI_BETA, x2);
            int32_t t = mod_sub(y, bx2);
            int32_t qt = mod_pow7(t);
            int32_t u = mod_sub(x, qt);
            int32_t qu = mod_pow7(u);
            int32_t v = mod_sub(t, qu);
            state[i] = u;
            state[i + 1] = v;
        }

        mds_multiply_avx2(state);
    }
    memcpy(output, state, WISP_N * sizeof(int32_t));
}

// =========================================================================
// Benchmark Driver
// =========================================================================
int main() {
    printf("====================================================\n");
    printf("  Arithmetization-Friendly Hash Benchmark\n");
    printf("  Security Level: ~128-bit | Field: 31-bit Prime\n");
    printf("  State Width: N=%d\n", WISP_N);
    printf("====================================================\n");

    int loops = 10000;

    int32_t pos_in[WISP_N] __attribute__((aligned(32)));
    int32_t pos_out[WISP_N] __attribute__((aligned(32)));
    int32_t bf_in[WISP_N]  __attribute__((aligned(32)));
    int32_t bf_out[WISP_N] __attribute__((aligned(32)));
    for (int i = 0; i < WISP_N; i++) {
        pos_in[i] = i + 1;
        bf_in[i]  = i + 1;
    }

    /* ── Benchmark 1: WISP-Cauchy (ablation, Cauchy MDS, R=4) ── */
    clock_t start = clock();
    for (int i = 0; i < loops; i++) {
        bf_in[0] = i + 1;
        wisp_hash_cauchy(bf_in, bf_out);
    }
    clock_t end = clock();
    double wisp_us = ((double)(end - start) * 1e6 / CLOCKS_PER_SEC) / loops;

    /* ── Benchmark 2: WISP-Butterfly (main design, WH + batch inv) ── */
    start = clock();
    for (int i = 0; i < loops; i++) {
        bf_in[0] = i + 1;
        wisp_hash(bf_in, bf_out);
    }
    end = clock();
    double wisp_bf_us = ((double)(end - start) * 1e6 / CLOCKS_PER_SEC) / loops;

    /* ── Benchmark 3: Poseidon (Dense MDS — Ablation) ── */
    start = clock();
    for (int i = 0; i < loops; i++) {
        pos_in[0] = i + 1;
        poseidon_hash_dense(pos_in, pos_out);
    }
    end = clock();
    double pos_dense_us = ((double)(end - start) * 1e6 / CLOCKS_PER_SEC) / loops;

    /* ── Benchmark 4: Poseidon (Sparse MDS — Optimized) ── */
    start = clock();
    for (int i = 0; i < loops; i++) {
        pos_in[0] = i + 1;
        poseidon_hash_optimized(pos_in, pos_out);
    }
    end = clock();
    double pos_sparse_us = ((double)(end - start) * 1e6 / CLOCKS_PER_SEC) / loops;

    /* ── Benchmark 5: Anemoi-style (Flystel x^7, Dense MDS, R=12) ── */
    int32_t anem_in[WISP_N] __attribute__((aligned(32)));
    int32_t anem_out[WISP_N] __attribute__((aligned(32)));
    for (int i = 0; i < WISP_N; i++) anem_in[i] = i + 1;
    start = clock();
    for (int i = 0; i < loops; i++) {
        anem_in[0] = i + 1;
        anemoi_hash(anem_in, anem_out);
    }
    end = clock();
    double anem_us = ((double)(end - start) * 1e6 / CLOCKS_PER_SEC) / loops;

    /* ── Results ── */
    printf("\n[Performance Results]\n");
    printf("  WISP-Butterfly (WH,      R=%d)  : %8.2f us / eval\n",
           WISP_ROUNDS, wisp_bf_us);
    printf("  WISP-Cauchy  (MDS,       R=%d)  : %8.2f us / eval  (ablation)\n",
           WISP_ROUNDS_CAUCHY, wisp_us);
    printf("  Poseidon (Sparse MDS, Optimized) : %8.2f us / eval\n",
           pos_sparse_us);
    printf("  Poseidon (Dense MDS, Ablation)   : %8.2f us / eval\n",
           pos_dense_us);
    printf("  Anemoi-style (Flystel, Dense MDS): %8.2f us / eval\n",
           anem_us);

    printf("\n[Comparison — WISP-Butterfly vs All]\n");
    printf("  vs Poseidon-Sparse (optimized) : WISP-BF is %.1fX faster\n",
           pos_sparse_us / wisp_bf_us);
    printf("  vs Poseidon-Dense  (ablation)  : WISP-BF is %.1fX faster\n",
           pos_dense_us / wisp_bf_us);
    printf("  vs Anemoi-style (Flystel+MDS)  : WISP-BF is %.1fX faster\n",
           anem_us / wisp_bf_us);
    printf("  vs WISP-Cauchy (ablation)      : WISP-BF is %.1fX faster\n",
           wisp_us / wisp_bf_us);

    printf("====================================================\n");

    return 0;
}
