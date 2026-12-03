#ifndef RECOVERY_CRYPTO_H
#define RECOVERY_CRYPTO_H
#include <stddef.h>
#include <stdint.h>
int recovery_random(void *out, size_t size);
void recovery_zero(void *data, size_t size);
int recovery_sha512(const void *data, size_t size, uint8_t out[64]);
int recovery_hmac512(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[64]);
int recovery_hkdf512(const void *key, size_t key_size, const void *salt, size_t salt_size,
    const void *info, size_t info_size, void *out, size_t out_size);
#endif
