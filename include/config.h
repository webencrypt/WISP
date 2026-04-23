#ifndef CONFIG_H
#define CONFIG_H

#include <stdint.h>

// ==========================================================
// WISP Parameter Configuration
// ==========================================================
// WISP-p uses Walsh-Hadamard butterfly linear layer (B=34).
// Set A: Conservative (256-bit margin, R=7)
// Set B: Recommended  (192-bit margin, R=6)
// Set C: Performance  (128-bit margin, R=5)

#ifndef WISP_PARAM_SET
#define WISP_PARAM_SET 3
#endif

#define WISP_Q     2130706433   // NTT-friendly prime: 127 * 2^24 + 1, gcd(3,p-1)=1
#define SEED_BYTES 16           // 128-bit seed
#define HASH_BYTES 32           // 256-bit output
#define WISP_N     64           // State width (field elements)

#if WISP_PARAM_SET == 1
    #define WISP_ROUNDS 7
    #define NAME_STR "WISP-64 (Conservative)"
#elif WISP_PARAM_SET == 2
    #define WISP_ROUNDS 6
    #define NAME_STR "WISP-64 (Recommended)"
#else
    #define WISP_ROUNDS 5
    #define NAME_STR "WISP-64 (Performance)"
#endif

// Legacy Cauchy-MDS round counts (ablation benchmark only)
#define WISP_ROUNDS_CAUCHY 4

// MPCitH / GGM tree parameters
#define MPC_PARTIES    128
#define WISP_TAU       19
#define TREE_DEPTH     7
#define MAX_TREE_NODES 256
#define TREE_BUF_SIZE  (MAX_TREE_NODES * SEED_BYTES)

#endif // CONFIG_H
