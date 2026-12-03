#ifndef RECOVERY_CHACHA_H
#define RECOVERY_CHACHA_H
#include <stddef.h>
#include <stdint.h>
void recovery_chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t out[64]);
int recovery_chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
    const void *input, void *output, size_t size);
#endif
