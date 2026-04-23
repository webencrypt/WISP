#include "aes_prg.h"
#include "aes_core.h"
#include <string.h>
#include <wmmintrin.h>

static inline void AES_128_Encrypt(__m128i *in, __m128i *out, __m128i *key_schedule) {
    __m128i m = _mm_loadu_si128(in);

    m = _mm_xor_si128(m, key_schedule[0]);
    m = _mm_aesenc_si128(m, key_schedule[1]);
    m = _mm_aesenc_si128(m, key_schedule[2]);
    m = _mm_aesenc_si128(m, key_schedule[3]);
    m = _mm_aesenc_si128(m, key_schedule[4]);
    m = _mm_aesenc_si128(m, key_schedule[5]);
    m = _mm_aesenc_si128(m, key_schedule[6]);
    m = _mm_aesenc_si128(m, key_schedule[7]);
    m = _mm_aesenc_si128(m, key_schedule[8]);
    m = _mm_aesenc_si128(m, key_schedule[9]);
    m = _mm_aesenc_si128(m, key_schedule[10]);

    _mm_storeu_si128(out, m);
}

void aes_prg_init(aes_prg_ctx *ctx, const uint8_t *seed, int seed_len) {
    uint8_t key[16] = {0};
    int copy_len = (seed_len >= 16) ? 16 : seed_len;
    memcpy(key, seed, copy_len);

    AES_128_Key_Expansion(key, ctx->key_schedule);
    ctx->ctr_vec = _mm_setzero_si128();
    ctx->buffer_pos = 16;
}

void aes_prg_read(aes_prg_ctx *ctx, uint8_t *out, size_t out_len) {
    size_t bytes_generated = 0;

    while (bytes_generated < out_len) {
        if (ctx->buffer_pos == 16) {
            __m128i out_block;
            AES_128_Encrypt(&ctx->ctr_vec, &out_block, ctx->key_schedule);
            _mm_storeu_si128((__m128i*)ctx->buffer, out_block);
            ctx->ctr_vec = _mm_add_epi64(ctx->ctr_vec, _mm_set_epi64x(0, 1));
            ctx->buffer_pos = 0;
        }

        size_t available = 16 - ctx->buffer_pos;
        size_t needed = out_len - bytes_generated;
        size_t to_copy = (available < needed) ? available : needed;

        memcpy(out + bytes_generated, ctx->buffer + ctx->buffer_pos, to_copy);
        ctx->buffer_pos += to_copy;
        bytes_generated += to_copy;
    }
}