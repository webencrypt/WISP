#ifndef AES_HASH_H
#define AES_HASH_H

#include <stdint.h>
#include <stddef.h>

// AES-NI based sponge hash: variable-length input -> 256-bit output
void aes_hash(const uint8_t *data, size_t len, uint8_t *out);

#endif // AES_HASH_H