#ifndef WISP_8_H
#define WISP_8_H

#include <stdint.h>
#include <stddef.h>

// =========================================================================
// WISP-8: GF(256) Half-State SPN for MPCitH Post-Quantum Signatures
// =========================================================================
// State: N=64 bytes (4 x 128-bit lanes)
// Non-linear layer: AES SubBytes+MixColumns on lanes 0,1 only (32 S-boxes/round)
// Linear lanes: Constant injection on lanes 2,3
// Global diffusion: XOR butterfly across all 4 lanes
// R=4 rounds, 128 total S-boxes (36% fewer than AES-128's 200)
// =========================================================================

#define WISP8_STATE_BYTES 64
#define WISP8_ROUNDS      4

void wisp8_init(void);

// Core WISP-8 permutation (Half-State SPN): in-place on 64-byte state
void wisp8_permute(uint8_t state[WISP8_STATE_BYTES]);

// WISP-8 sponge hash: variable-length input -> 32-byte output
void wisp8_hash(const uint8_t *msg, size_t msg_len, uint8_t out[32]);

// Legacy Full-SPN variant (ablation benchmark only, R=4, 256 S-boxes)
void wisp8_permute_full(uint8_t state[WISP8_STATE_BYTES]);

#endif // WISP_8_H
