#ifndef NTT_H
#define NTT_H

#include <stdint.h>
#include <immintrin.h>
#include "config.h"

// Montgomery constants for Q = 2130706433
#define MONT_R_SQUARED (int32_t)402124772
#define MONT_Q_INV     (int32_t)2130706431U

// Scalar modular arithmetic
int32_t mod_add(int32_t a, int32_t b);
int32_t mod_sub(int32_t a, int32_t b);
int32_t mod_mul(int32_t a, int32_t b);
int32_t mod_inv(int32_t a);
int32_t mod_pow(int32_t base, int32_t exp);

// AVX2 vectorized modular arithmetic
__m256i avx2_mod_add(__m256i a, __m256i b);
__m256i avx2_mod_sub(__m256i a, __m256i b);
__m256i avx2_mod_mul(__m256i a, __m256i b);
__m256i avx2_mod_inv(__m256i a);

// Cube S-box: elems[i] = elems[i]^3 (scalar and AVX2 variants)
void batch_cube(int32_t *elems, int n);
void batch_cube_avx2(int32_t *elems, int n);

// Montgomery domain conversion
void to_montgomery(int32_t *poly, int n);
void from_montgomery(int32_t *poly, int n);

// Number Theoretic Transform
void init_ntt_constants(int n);
void ntt(int32_t* poly, int n);
void inv_ntt(int32_t* poly, int n);

#endif // NTT_H