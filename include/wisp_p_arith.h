#ifndef WISP_P_ARITH_H
#define WISP_P_ARITH_H

#include <stdint.h>
#include <stddef.h>
#include "config.h"

// =========================================================================
// WISP-p Core API (Walsh-Hadamard butterfly + batch inversion)
// =========================================================================

// Walsh-Hadamard butterfly linear layer: O(N log N) add/sub, zero multiplications
void butterfly_mix_avx2(int32_t *state);

// WISP Hash: fixed-size field state, Davies-Meyer feedforward
void wisp_hash(const int32_t *input, int32_t *output);

// WISP Sponge Hash: variable-length input -> 32-byte / 256-bit output
void wisp_sponge(const uint8_t *msg, size_t len, uint8_t *out_hash);

// =========================================================================
// Legacy / Benchmark-only API (Cauchy MDS variant, ablation comparison)
// =========================================================================

// Dense Cauchy MDS matrix multiplication (also used by Poseidon benchmark)
void mds_multiply_avx2(int32_t *state);

// Cauchy-MDS variant hash (R=4, for ablation benchmark only)
void wisp_hash_cauchy(const int32_t *input, int32_t *output);

#endif // WISP_P_ARITH_H
