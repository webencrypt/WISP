#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "wisp_8.h"

static void print_faest_estimate(const char *label, int sboxes) {
    double base_kb = 1.5;
    double view_kb = (sboxes * 15.0) / 1024.0;
    printf("  %-22s : %3d S-boxes  -> ~%.1f KB signature\n",
           label, sboxes, base_kb + view_kb);
}

int main() {
    printf("====================================================\n");
    printf("  WISP-8 Hash (GF(256)) Benchmark\n");
    printf("  State: %d Bytes | Half-State R=%d\n",
           WISP8_STATE_BYTES, WISP8_ROUNDS);
    printf("====================================================\n");

    uint8_t state[WISP8_STATE_BYTES] __attribute__((aligned(32)));
    uint8_t state_full[WISP8_STATE_BYTES] __attribute__((aligned(32)));
    memset(state, 0, WISP8_STATE_BYTES);
    memset(state_full, 0, WISP8_STATE_BYTES);
    int loops = 100000;

    wisp8_permute(state);
    wisp8_permute_full(state_full);

    /* Half-State SPN (main design) */
    clock_t start = clock();
    for (int i = 0; i < loops; i++)
        wisp8_permute(state);
    clock_t end = clock();
    double half_us = ((double)(end - start) * 1e6 / CLOCKS_PER_SEC) / loops;

    /* Full SPN (ablation) */
    start = clock();
    for (int i = 0; i < loops; i++)
        wisp8_permute_full(state_full);
    end = clock();
    double full_us = ((double)(end - start) * 1e6 / CLOCKS_PER_SEC) / loops;

    int half_sboxes = 32 * WISP8_ROUNDS;    /* 32*4 = 128 */
    int full_sboxes = 64 * 4;               /* 64*4 = 256 (ablation) */
    int aes_sboxes  = 200;

    printf("\n[Permutation Latency]\n");
    printf("  Half-State (R=%d, 32 S-box/round) : %8.3f us  <-- main design\n",
           WISP8_ROUNDS, half_us);
    printf("  Full SPN   (R=4, 64 S-box/round)  : %8.3f us  (ablation)\n",
           full_us);

    printf("\n[Estimated MPCitH Signature Size (FAEST model: 1500 + 15*N_sbox B)]\n");
    print_faest_estimate("WISP-8 Half-State", half_sboxes);
    print_faest_estimate("WISP-8 Full SPN", full_sboxes);
    print_faest_estimate("AES-128 (reference)", aes_sboxes);

    printf("\n  Half-State vs AES-128 : %.0f%% smaller signature\n",
           100.0 * (1.0 - (1500.0 + half_sboxes * 15.0) /
                          (1500.0 + aes_sboxes  * 15.0)));
    printf("====================================================\n");

    return 0;
}
