#include "ntt.h"
#include "config.h"
#include <immintrin.h>

static int32_t G_N_INIT = 0;
static int32_t G_W_POWERS[WISP_N];

static inline int32_t mont_reduce(int64_t t) {
    int64_t m = (int64_t)((int32_t)t) * MONT_Q_INV;
    int64_t t_prime = (t - m * WISP_Q) >> 32;
    return (int32_t)((t_prime < 0) ? t_prime + WISP_Q : t_prime);
}

inline int32_t mod_add(int32_t a, int32_t b) {
    int64_t r = (int64_t)a + b;
    return (int32_t)(r >= WISP_Q ? r - WISP_Q : r);
}

inline int32_t mod_sub(int32_t a, int32_t b) {
    int32_t r = a - b;
    return r < 0 ? r + WISP_Q : r;
}

inline int32_t mod_mul(int32_t a, int32_t b) {
    return mont_reduce((int64_t)a * b);
}

int32_t mod_pow(int32_t base, int32_t exp) {
    int32_t res = mont_reduce((int64_t)1 * MONT_R_SQUARED);
    while (exp > 0) {
        if (exp % 2 == 1) res = mod_mul(res, base);
        base = mod_mul(base, base);
        exp /= 2;
    }
    return res;
}

int32_t mod_inv(int32_t a) {
    return mod_pow(a, WISP_Q - 2);
}

void batch_cube(int32_t *elems, int n) {
    for (int i = 0; i < n; i++) {
        int32_t x2 = mod_mul(elems[i], elems[i]);
        elems[i] = mod_mul(x2, elems[i]);
    }
}

void batch_cube_avx2(int32_t *elems, int n) {
    for (int i = 0; i < n; i += 8) {
        __m256i x = _mm256_load_si256((__m256i*)&elems[i]);
        __m256i x2 = avx2_mod_mul(x, x);
        __m256i x3 = avx2_mod_mul(x2, x);
        _mm256_store_si256((__m256i*)&elems[i], x3);
    }
}

static const int32_t Q_arr[8] = {WISP_Q, WISP_Q, WISP_Q, WISP_Q, WISP_Q, WISP_Q, WISP_Q, WISP_Q};
static const int32_t Q_INV_arr[8] = {MONT_Q_INV, MONT_Q_INV, MONT_Q_INV, MONT_Q_INV, MONT_Q_INV, MONT_Q_INV, MONT_Q_INV, MONT_Q_INV};

inline __m256i avx2_mod_add(__m256i a, __m256i b) {
    __m256i q = _mm256_loadu_si256((__m256i const*)Q_arr);
    __m256i sum = _mm256_add_epi32(a, b);
    __m256i sub = _mm256_sub_epi32(sum, q);
    return _mm256_min_epu32(sum, sub);
}

inline __m256i avx2_mod_sub(__m256i a, __m256i b) {
    __m256i q = _mm256_loadu_si256((__m256i const*)Q_arr);
    __m256i diff = _mm256_sub_epi32(a, b);
    __m256i mask = _mm256_cmpgt_epi32(_mm256_setzero_si256(), diff);
    __m256i add_q = _mm256_add_epi32(diff, q);
    return _mm256_blendv_epi8(diff, add_q, mask);
}

inline __m256i avx2_mod_mul(__m256i a, __m256i b) {
    __m256i q = _mm256_loadu_si256((__m256i const*)Q_arr);
    __m256i q_inv = _mm256_loadu_si256((__m256i const*)Q_INV_arr);

    __m256i prod_even = _mm256_mul_epu32(a, b);
    __m256i m_even = _mm256_mul_epu32(prod_even, q_inv);
    __m256i mq_even = _mm256_mul_epu32(m_even, q);
    __m256i t_even = _mm256_add_epi64(prod_even, mq_even);
    t_even = _mm256_srli_epi64(t_even, 32);

    __m256i a_odd = _mm256_shuffle_epi32(a, 0xF5);
    __m256i b_odd = _mm256_shuffle_epi32(b, 0xF5);
    __m256i prod_odd = _mm256_mul_epu32(a_odd, b_odd);
    __m256i m_odd = _mm256_mul_epu32(prod_odd, q_inv);
    __m256i mq_odd = _mm256_mul_epu32(m_odd, q);
    __m256i t_odd = _mm256_add_epi64(prod_odd, mq_odd);
    t_odd = _mm256_srli_epi64(t_odd, 32);

    __m256i t_odd_shifted = _mm256_slli_epi64(t_odd, 32);
    __m256i t_merged = _mm256_or_si256(t_even, t_odd_shifted);

    __m256i sub_q = _mm256_sub_epi32(t_merged, q);
    return _mm256_min_epu32(t_merged, sub_q);
}

__m256i avx2_mod_inv(__m256i a) {
    __m256i res = _mm256_set1_epi32(mont_reduce((int64_t)1 * MONT_R_SQUARED));
    __m256i base = a;
    int32_t exp = WISP_Q - 2;

    while (exp > 0) {
        if (exp % 2 == 1) res = avx2_mod_mul(res, base);
        base = avx2_mod_mul(base, base);
        exp /= 2;
    }
    return res;
}

void to_montgomery(int32_t *poly, int n) {
    for(int i=0; i<n; i++) {
        poly[i] = mont_reduce((int64_t)poly[i] * MONT_R_SQUARED);
    }
}

void from_montgomery(int32_t *poly, int n) {
    for(int i=0; i<n; i++) {
        poly[i] = mont_reduce((int64_t)poly[i]);
    }
}

void init_ntt_constants(int n) {
    if (G_N_INIT == n) return;
    int32_t g = 3;
    int32_t root = mod_pow(g, (WISP_Q - 1) / n);

    int32_t w = mont_reduce((int64_t)1 * MONT_R_SQUARED);
    int32_t w_step = mont_reduce((int64_t)root * MONT_R_SQUARED);

    for (int i = 0; i < n; i++) {
        G_W_POWERS[i] = w;
        w = mod_mul(w, w_step);
    }
    G_N_INIT = n;
}

void ntt(int32_t* poly, int n) {
    if (G_N_INIT != n) init_ntt_constants(n);

    for (int i = 1, j = 0; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) {
            int32_t temp = poly[i];
            poly[i] = poly[j];
            poly[j] = temp;
        }
    }

    for (int len = 2; len <= n; len <<= 1) {
        int half = len >> 1;
        int step = n / len;
        for (int i = 0; i < n; i += len) {
            for (int j = 0; j < half; j++) {
                int32_t w = G_W_POWERS[j * step];
                int32_t u = poly[i + j];
                int32_t v = mod_mul(poly[i + j + half], w);
                poly[i + j] = mod_add(u, v);
                poly[i + j + half] = mod_sub(u, v);
            }
        }
    }
}

void inv_ntt(int32_t* poly, int n) {
    if (G_N_INIT != n) init_ntt_constants(n);

    for (int i = 1, j = 0; i < n; i++) {
        int bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) {
            int32_t temp = poly[i];
            poly[i] = poly[j];
            poly[j] = temp;
        }
    }

    for (int len = 2; len <= n; len <<= 1) {
        int half = len >> 1;
        int step = n / len;
        for (int i = 0; i < n; i += len) {
            for (int j = 0; j < half; j++) {
                int idx = (n - j * step) % n;
                int32_t w = G_W_POWERS[idx];
                int32_t u = poly[i + j];
                int32_t v = mod_mul(poly[i + j + half], w);
                poly[i + j] = mod_add(u, v);
                poly[i + j + half] = mod_sub(u, v);
            }
        }
    }

    int32_t n_inv = mod_pow(mont_reduce((int64_t)n * MONT_R_SQUARED), WISP_Q - 2);
    for (int i = 0; i < n; i++) {
        poly[i] = mod_mul(poly[i], n_inv);
    }
}