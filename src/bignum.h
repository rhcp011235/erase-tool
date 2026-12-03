#ifndef RECOVERY_BIGNUM_H
#define RECOVERY_BIGNUM_H
#include <stdint.h>
#include <stddef.h>
#define RECOVERY_BN_WORDS 96
typedef struct { uint32_t word[RECOVERY_BN_WORDS]; } recovery_bn;
int recovery_bn_import(recovery_bn *out, const void *big_endian, size_t size);
void recovery_bn_export(const recovery_bn *value, uint8_t out[384]);
int recovery_bn_compare(const recovery_bn *a, const recovery_bn *b);
void recovery_bn_mod_add(recovery_bn *out, const recovery_bn *a, const recovery_bn *b, const recovery_bn *modulus);
void recovery_bn_mod_sub(recovery_bn *out, const recovery_bn *a, const recovery_bn *b, const recovery_bn *modulus);
/* Inputs must be reduced modulo modulus; output may alias input. */
void recovery_bn_mod_mul(recovery_bn *out, const recovery_bn *a, const recovery_bn *b, const recovery_bn *modulus);
void recovery_bn_mod_pow(recovery_bn *out, const recovery_bn *base, const uint8_t *exponent,
    size_t exponent_size, const recovery_bn *modulus);
#endif
