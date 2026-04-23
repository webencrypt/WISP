#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "config.h"
#include "aes_core.h"
#include "aes_hash.h"
#include "ggm.h"
#include "wisp_p.h"
#include "wisp_p_arith.h"
#include "wisp_8.h"

static int test_result = 0;
static uint8_t *leaves = NULL;

#define ASSERT(cond, msg) do { \
    if(!(cond)) { printf("[FAIL] %s\n", msg); test_result = 1; goto cleanup; } \
    else { printf("[PASS] %s\n", msg); } \
} while(0)

static const uint8_t WISP_P_KAT_FIRST16[16] = {
    0x01, 0x00, 0xda, 0x79, 0x01, 0x00, 0x55, 0x72,
    0x01, 0x00, 0xfe, 0x20, 0x01, 0x00, 0x04, 0x26
};

int main() {
    printf("=============================================\n");
    printf("  WISP Functional Verification Test\n");
    printf("  Config: %s (Rounds=%d)\n", NAME_STR, WISP_ROUNDS);
    printf("=============================================\n");

    uint8_t root_seed[SEED_BYTES];
    memset(root_seed, 0x12, SEED_BYTES);

    printf("Step 1: Generating GGM Tree...\n");
    leaves = malloc(MPC_PARTIES * SEED_BYTES);
    if (!leaves) { printf("[FAIL] malloc failed\n"); return 1; }
    ggm_expand_all(root_seed, leaves);
    ASSERT(leaves[0] != 0, "GGM Expansion produced non-zero output");

    printf("Step 2: Committing leaves (Hash)...\n");
    uint8_t hash_out[HASH_BYTES];
    aes_hash(leaves, SEED_BYTES, hash_out);
    ASSERT(hash_out[0] != 0, "AES-Hash produced non-zero output");

    printf("Step 3: Running WISP Core Evaluation...\n");
    uint32_t public_key[WISP_N];
    wisp_p_evaluate_core(root_seed, public_key);

    printf("  -> WISP Output[0]: %u\n", public_key[0]);
    ASSERT(public_key[0] < WISP_Q, "Output element is within field range");

    printf("Step 4: Checking Consistency...\n");
    uint32_t public_key_2[WISP_N];
    wisp_p_evaluate_core(root_seed, public_key_2);

    int cmp = memcmp(public_key, public_key_2, WISP_N * sizeof(uint32_t));
    ASSERT(cmp == 0, "WISP evaluation is deterministic");

    printf("Step 5: WISP-p Sponge KAT (32 zero bytes)...\n");
    {
        uint8_t msg[32] = {0};
        uint8_t sponge_out[32] = {0};
        wisp_sponge(msg, 32, sponge_out);
        ASSERT(memcmp(sponge_out, WISP_P_KAT_FIRST16, 16) == 0,
               "WISP-p Sponge output matches known-answer test vector");
    }

    printf("Step 6: WISP-8 Permutation Determinism...\n");
    {
        uint8_t s1[WISP8_STATE_BYTES] = {0};
        uint8_t s2[WISP8_STATE_BYTES] = {0};
        wisp8_permute(s1);
        wisp8_permute(s2);
        ASSERT(memcmp(s1, s2, WISP8_STATE_BYTES) == 0,
               "WISP-8 permutation is deterministic");

        int nonzero = 0;
        for (int i = 0; i < WISP8_STATE_BYTES; i++)
            if (s1[i] != 0) nonzero++;
        ASSERT(nonzero > 50, "WISP-8 output has high entropy (>50/64 non-zero bytes)");
    }

    printf("\n>>> ALL WISP TESTS PASSED! <<<\n");

cleanup:
    free(leaves);
    return test_result;
}
