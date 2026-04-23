#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include "wisp_p.h"
#include "config.h"

int hamming_distance(const uint32_t *a, const uint32_t *b, int len) {
    int dist = 0;
    for (int i = 0; i < len; i++) {
        uint32_t xor_val = a[i] ^ b[i];
        // Count set bits
        while (xor_val) {
            if (xor_val & 1) dist++;
            xor_val >>= 1;
        }
    }
    return dist;
}

int main() {
    printf("=============================================\n");
    printf("  WISP Avalanche Effect Test\n");
    printf("=============================================\n");

    uint8_t seed[SEED_BYTES];
    uint32_t out1[WISP_N];
    uint32_t out2[WISP_N];

    int samples = 10000;
    double total_flip_rate = 0.0;
    int total_bits = WISP_N * 32;

    srand(12345);

    for (int i = 0; i < samples; i++) {
        for(int j=0; j<SEED_BYTES; j++) seed[j] = rand() & 0xFF;

        wisp_p_evaluate_core(seed, out1);

        int byte_idx = rand() % SEED_BYTES;
        int bit_idx = rand() % 8;
        seed[byte_idx] ^= (1 << bit_idx);

        wisp_p_evaluate_core(seed, out2);

        int dist = hamming_distance(out1, out2, WISP_N);
        double rate = (double)dist / total_bits;
        total_flip_rate += rate;
    }

    double avg_flip_rate = total_flip_rate / samples;

    printf("Samples: %d\n", samples);
    printf("Total Output Bits: %d\n", total_bits);
    printf("Avg Flip Rate: %.4f (Ideal: 0.5000)\n", avg_flip_rate);

    if (avg_flip_rate > 0.48 && avg_flip_rate < 0.52) {
        printf("[PASS] Excellent Avalanche Effect!\n");
        return 0;
    } else {
        printf("[WARN] Bias detected. Check diffusion layer.\n");
        return 1;
    }
}