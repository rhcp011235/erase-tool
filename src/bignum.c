#include "bignum.h"
#include "crypto.h"
#include <string.h>
int recovery_bn_import(recovery_bn *out, const void *big_endian, size_t size) {
    if (!out || (!big_endian && size) || size > 384) return -1;
    memset(out, 0, sizeof(*out));
    const uint8_t *p = big_endian;
    for (size_t i = 0; i < size; ++i) out->word[i / 4] |= (uint32_t)p[size - i - 1] << (8 * (i % 4));
    return 0;
}
void recovery_bn_export(const recovery_bn *value, uint8_t out[384]) {
    for (size_t i = 0; i < 384; ++i) out[383 - i] = (uint8_t)(value->word[i / 4] >> (8 * (i % 4)));
}
int recovery_bn_compare(const recovery_bn *a, const recovery_bn *b) {
    for (size_t i = RECOVERY_BN_WORDS; i--;) {
        if (a->word[i] != b->word[i]) return a->word[i] > b->word[i] ? 1 : -1;
    }
    return 0;
}
static void subtract(recovery_bn *out, const recovery_bn *a, const recovery_bn *b) {
    uint64_t borrow = 0;
    for (size_t i = 0; i < RECOVERY_BN_WORDS; ++i) {
        uint64_t x = a->word[i], y = (uint64_t)b->word[i] + borrow;
        out->word[i] = (uint32_t)(x - y); borrow = x < y;
    }
}
void recovery_bn_mod_add(recovery_bn *out, const recovery_bn *a, const recovery_bn *b, const recovery_bn *modulus) {
    recovery_bn sum;
    uint64_t carry = 0;
    for (size_t i = 0; i < RECOVERY_BN_WORDS; ++i) {
        carry += (uint64_t)a->word[i] + b->word[i];
        sum.word[i] = (uint32_t)carry; carry >>= 32;
    }
    if (carry || recovery_bn_compare(&sum, modulus) >= 0) subtract(&sum, &sum, modulus);
    *out = sum;
    recovery_zero(&sum, sizeof(sum));
}
void recovery_bn_mod_sub(recovery_bn *out, const recovery_bn *a, const recovery_bn *b, const recovery_bn *modulus) {
    recovery_bn difference;
    if (recovery_bn_compare(a, b) >= 0) subtract(&difference, a, b);
    else { subtract(&difference, b, a); subtract(&difference, modulus, &difference); }
    *out = difference;
    recovery_zero(&difference, sizeof(difference));
}
void recovery_bn_mod_mul(recovery_bn *out, const recovery_bn *a, const recovery_bn *b, const recovery_bn *modulus) {
    recovery_bn sum = {{0}}, factor = *a;
    for (size_t i = 0; i < RECOVERY_BN_WORDS; ++i) {
        for (unsigned bit = 0; bit < 32; ++bit) {
            if ((b->word[i] >> bit) & 1) recovery_bn_mod_add(&sum, &sum, &factor, modulus);
            recovery_bn_mod_add(&factor, &factor, &factor, modulus);
        }
    }
    *out = sum;
    recovery_zero(&sum, sizeof(sum)); recovery_zero(&factor, sizeof(factor));
}
void recovery_bn_mod_pow(recovery_bn *out, const recovery_bn *base, const uint8_t *exponent,
    size_t exponent_size, const recovery_bn *modulus) {
    recovery_bn result = {{1}};
    for (size_t i = 0; i < exponent_size; ++i) {
        for (unsigned bit = 8; bit--;) {
            recovery_bn_mod_mul(&result, &result, &result, modulus);
            if ((exponent[i] >> bit) & 1) recovery_bn_mod_mul(&result, &result, base, modulus);
        }
    }
    *out = result; recovery_zero(&result, sizeof(result));
}
