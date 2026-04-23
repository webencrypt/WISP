#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include "wisp_p.h"
#include "wisp_p_arith.h"
#include "config.h"

#define N_LOOPS 100000
#define SPONGE_MSG_LEN 4096

int main() {
    printf("=============================================\n");
    printf("  WISP Performance Benchmark\n");
    printf("  Config: %s (N=%d, R=%d)\n", NAME_STR, WISP_N, WISP_ROUNDS);
    printf("=============================================\n");

    uint8_t seed[SEED_BYTES];
    memset(seed, 0x42, SEED_BYTES);
    uint32_t output[WISP_N] __attribute__((aligned(32)));

    clock_t start_time = clock();

    for(int i=0; i<N_LOOPS; i++) {
        wisp_p_evaluate_core(seed, output);
    }

    clock_t end_time = clock();
    double avg_us = ((double)(end_time - start_time) * 1e6 / CLOCKS_PER_SEC) / N_LOOPS;
    printf("\n[Primitive Latency]\n");
    printf("  WISP Core: %.3f us\n", avg_us);

    // --- Part 2: Sponge Throughput ---
    printf("\n[Sponge Throughput Test]\n");
    uint8_t *msg = malloc(SPONGE_MSG_LEN);
    memset(msg, 0xAB, SPONGE_MSG_LEN);
    uint8_t hash_out[32];

    int sponge_loops = 5000;
    start_time = clock();

    for(int i=0; i<sponge_loops; i++) {
        wisp_sponge(msg, SPONGE_MSG_LEN, hash_out);
    }

    end_time = clock();
    double total_bytes = (double)sponge_loops * SPONGE_MSG_LEN;
    double total_sec = (double)(end_time - start_time) / CLOCKS_PER_SEC;
    double mb_per_sec = (total_bytes / (1024*1024)) / total_sec;

    printf("  Message Size: %d Bytes\n", SPONGE_MSG_LEN);
    printf("  Throughput:   %.2f MB/s\n", mb_per_sec);

    free(msg);
    return 0;
}