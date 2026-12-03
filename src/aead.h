#ifndef RECOVERY_AEAD_H
#define RECOVERY_AEAD_H
#include <stddef.h>
#include <stdint.h>
int recovery_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12], const void *aad, size_t aad_size,
    const void *plain, size_t size, void *cipher, uint8_t tag[16]);
int recovery_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12], const void *aad, size_t aad_size,
    const void *cipher, size_t size, const uint8_t tag[16], void *plain);
#endif
