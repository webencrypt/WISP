#include "wisp_p.h"
#include "wisp_p_arith.h"
#include "ntt.h"
#include "config.h"
#include "aes_prg.h"
#include <string.h>

void wisp_p_evaluate_core(const uint8_t *s, uint32_t *y) {
    int32_t input_poly[WISP_N] __attribute__((aligned(32)));

    // Expand 16-byte seed into N field elements via AES-CTR PRG
    aes_prg_ctx prg_ctx;
    aes_prg_init(&prg_ctx, s, SEED_BYTES);

    uint8_t buf[WISP_N * 4];
    aes_prg_read(&prg_ctx, buf, sizeof(buf));

    for(int i=0; i<WISP_N; i++) {
        uint32_t val;
        memcpy(&val, &buf[i*4], 4);
        input_poly[i] = val % WISP_Q;
    }

    // Apply WISP permutation with Davies-Meyer feedforward
    int32_t output_poly[WISP_N] __attribute__((aligned(32)));
    wisp_hash(input_poly, output_poly);

    for(int i=0; i<WISP_N; i++) {
        y[i] = (uint32_t)output_poly[i];
    }
}