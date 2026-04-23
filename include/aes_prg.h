#ifndef AES_PRG_H
#define AES_PRG_H

#include <stdint.h>
#include <stddef.h>
#include <wmmintrin.h>

typedef struct {
    __m128i key_schedule[11];
    __m128i ctr_vec;
    uint8_t buffer[16];
    int buffer_pos;
} aes_prg_ctx;

// AES-128 CTR mode pseudorandom generator
void aes_prg_init(aes_prg_ctx *ctx, const uint8_t *seed, int seed_len);
void aes_prg_read(aes_prg_ctx *ctx, uint8_t *out, size_t out_len);

#endif // AES_PRG_H