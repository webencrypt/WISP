#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "wisp_p_arith.h"

static const uint8_t EXPECTED_HASH[32] = {
    0x01, 0x00, 0xda, 0x79, 0x01, 0x00, 0x55, 0x72,
    0x01, 0x00, 0xfe, 0x20, 0x01, 0x00, 0x04, 0x26,
    0x00, 0x00, 0xad, 0x04, 0x00, 0x00, 0x79, 0x54,
    0x00, 0x00, 0xe1, 0x53, 0x00, 0x00, 0xeb, 0x5b
};

int main() {
    uint8_t msg[32] = {0};
    uint8_t out_hash[32] = {0};

    wisp_sponge(msg, 32, out_hash);

    printf("WISP Sponge Test Vector (input: 32 zero bytes)\n");
    printf("Output (256-bit / 32 bytes, hex):\n");
    for (int i = 0; i < 32; i++) {
        printf("%02x", out_hash[i]);
        if (i % 16 == 15) printf("\n");
    }

    if (memcmp(out_hash, EXPECTED_HASH, 32) == 0) {
        printf("[PASS] Full 32-byte test vector matches paper (Appendix D)\n");
        return 0;
    } else {
        printf("[FAIL] Test vector MISMATCH!\n");
        printf("Expected: ");
        for (int i = 0; i < 32; i++) printf("%02x", EXPECTED_HASH[i]);
        printf("\nGot:      ");
        for (int i = 0; i < 32; i++) printf("%02x", out_hash[i]);
        printf("\n");
        return 1;
    }
}
