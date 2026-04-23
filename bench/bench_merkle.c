#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "wisp_p_arith.h"
#include "ntt.h"
#include "mds_matrix.h"
#include "config.h"

/*
 * Merkle Tree Construction Benchmark
 *
 * Builds a binary Merkle tree over N_LEAVES leaves using different
 * AFH permutations. Measures end-to-end tree construction throughput.
 *
 * Hash function: compress(left || right) via sponge-like 2-to-1 hash.
 * Each internal node: absorb 2*RATE field elements, permute, squeeze.
 *
 * This is the standard application benchmark for ZKP-friendly hashes
 * (Merkle trees for state commitments, accumulation, etc.).
 */

#define RATE_INTS 32

static inline int32_t mod_pow5(int32_t x) {
    int64_t x2 = mod_mul(x, x);
    int64_t x4 = mod_mul(x2, x2);
    return mod_mul(x4, x);
}

static inline int32_t mod_pow7(int32_t x) {
    int64_t x2 = mod_mul(x, x);
    int64_t x4 = mod_mul(x2, x2);
    return mod_mul(mod_mul(x4, x2), x);
}

// ─── WISP-Butterfly compress: absorb 2*32 elements in one call ───
static void wisp_compress(const int32_t *left, const int32_t *right,
                          int32_t *out) {
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, left, RATE_INTS * sizeof(int32_t));
    memcpy(state + RATE_INTS, right, RATE_INTS * sizeof(int32_t));

    to_montgomery(state, WISP_N);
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
    from_montgomery(state, WISP_N);
    memcpy(out, state, RATE_INTS * sizeof(int32_t));
}

// ─── Poseidon compress (sparse optimized) ───
static int32_t SPARSE_W[WISP_N] __attribute__((aligned(32)));
static int32_t SPARSE_V[WISP_N] __attribute__((aligned(32)));
static int sparse_init_done = 0;

static void init_sparse_vectors(void) {
    if (sparse_init_done) return;
    for (int j = 0; j < WISP_N; j++) {
        SPARSE_W[j] = MDS_MATRIX_COL_MAJOR[j * WISP_N];
        SPARSE_V[j] = MDS_MATRIX_COL_MAJOR[j];
    }
    sparse_init_done = 1;
}

static void sparse_mds_multiply(int32_t *state) {
    int32_t s0_old = state[0];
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

    __m256i v_s0 = _mm256_set1_epi32(s0_old);
    for (int j = 0; j < WISP_N; j += 8) {
        __m256i vs = _mm256_load_si256((__m256i*)&state[j]);
        __m256i vv = _mm256_load_si256((__m256i*)&SPARSE_V[j]);
        vs = avx2_mod_add(vs, avx2_mod_mul(vv, v_s0));
        _mm256_store_si256((__m256i*)&state[j], vs);
    }
    state[0] = new_s0;
}

static void poseidon_compress(const int32_t *left, const int32_t *right,
                              int32_t *out) {
    init_sparse_vectors();
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, left, RATE_INTS * sizeof(int32_t));
    memcpy(state + RATE_INTS, right, RATE_INTS * sizeof(int32_t));

    for (int r = 0; r < 4; r++) {
        for (int i = 0; i < WISP_N; i++) {
            state[i] = mod_add(state[i], r * WISP_N + i + 1);
            state[i] = mod_pow5(state[i]);
        }
        mds_multiply_avx2(state);
    }
    for (int r = 0; r < 40; r++) {
        state[0] = mod_add(state[0], (4 + r) + 1);
        state[0] = mod_pow5(state[0]);
        sparse_mds_multiply(state);
    }
    for (int r = 0; r < 4; r++) {
        for (int i = 0; i < WISP_N; i++) {
            state[i] = mod_add(state[i], (44 + r) * WISP_N + i + 1);
            state[i] = mod_pow5(state[i]);
        }
        mds_multiply_avx2(state);
    }
    memcpy(out, state, RATE_INTS * sizeof(int32_t));
}

// ─── Anemoi-style compress ───
#define ANEMOI_BETA 3

static void anemoi_compress(const int32_t *left, const int32_t *right,
                            int32_t *out) {
    int32_t state[WISP_N] __attribute__((aligned(32)));
    memcpy(state, left, RATE_INTS * sizeof(int32_t));
    memcpy(state + RATE_INTS, right, RATE_INTS * sizeof(int32_t));

    for (int r = 0; r < 12; r++) {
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
    memcpy(out, state, RATE_INTS * sizeof(int32_t));
}

// ─── Merkle Tree Builder ───
typedef void (*compress_fn)(const int32_t*, const int32_t*, int32_t*);

static double bench_merkle(compress_fn fn, int n_leaves, const char *name) {
    int n_nodes = 2 * n_leaves - 1;
    int32_t (*tree)[RATE_INTS] = aligned_alloc(32,
        (size_t)n_nodes * RATE_INTS * sizeof(int32_t));

    for (int i = 0; i < n_leaves; i++)
        for (int j = 0; j < RATE_INTS; j++)
            tree[n_leaves - 1 + i][j] = (i * RATE_INTS + j + 1) % WISP_Q;

    clock_t start = clock();
    for (int i = n_leaves - 2; i >= 0; i--)
        fn(tree[2 * i + 1], tree[2 * i + 2], tree[i]);
    clock_t end = clock();

    double total_ms = (double)(end - start) * 1e3 / CLOCKS_PER_SEC;
    int internal_nodes = n_leaves - 1;
    double per_hash_us = total_ms * 1000.0 / internal_nodes;

    printf("  %-25s | %6d leaves | %8.2f ms total | %6.2f us/hash\n",
           name, n_leaves, total_ms, per_hash_us);

    free(tree);
    return total_ms;
}

int main() {
    printf("====================================================\n");
    printf("  Merkle Tree Construction Benchmark\n");
    printf("  Binary tree, field: F_%d, N=%d, rate=%d\n",
           WISP_Q, WISP_N, RATE_INTS);
    printf("====================================================\n");

    int leaf_counts[] = {1024, 4096, 16384, 65536};
    int n_sizes = sizeof(leaf_counts) / sizeof(leaf_counts[0]);

    for (int s = 0; s < n_sizes; s++) {
        int n = leaf_counts[s];
        printf("\n[%d leaves (%d internal hashes)]\n", n, n - 1);

        double wisp_ms   = bench_merkle(wisp_compress,    n, "WISP-Butterfly (R=5)");
        double pos_ms    = bench_merkle(poseidon_compress, n, "Poseidon-Sparse (8F+40P)");
        double anem_ms   = bench_merkle(anemoi_compress,  n, "Anemoi-style (Flystel)");

        printf("  ---\n");
        printf("  WISP vs Poseidon : %.1fX faster\n", pos_ms / wisp_ms);
        printf("  WISP vs Anemoi   : %.1fX faster\n", anem_ms / wisp_ms);
    }

    printf("\n====================================================\n");
    return 0;
}
