#include "srp.h"
#include "srp_group.h"
#include "bignum.h"
#include "crypto.h"
#include <string.h>
void recovery_srp_free(recovery_srp *state) {
    if (state) recovery_zero(state, sizeof(*state));
}
int recovery_srp_begin_seed(recovery_srp *state, const uint8_t seed[32]) {
    if (!state || !seed) return -1;
    memset(state, 0, sizeof(*state));
    memcpy(state->private_value + 8, seed, 32);
    /* The PE adds 0xc00 to the random exponent in its 10-word accumulator. */
    unsigned carry = 0xc00;
    for (size_t i = sizeof(state->private_value); i-- && carry;) {
        carry += state->private_value[i];
        state->private_value[i] = (uint8_t)carry;
        carry >>= 8;
    }
    recovery_bn modulus, generator = {{RECOVERY_SRP_GENERATOR}}, public_value;
    if (recovery_bn_import(&modulus, recovery_srp_modulus, sizeof(recovery_srp_modulus))) return -1;
    recovery_bn_mod_pow(&public_value, &generator, state->private_value, sizeof(state->private_value), &modulus);
    uint8_t padded[384]; recovery_bn_export(&public_value, padded);
    size_t start = 0;
    while (start < sizeof(padded) && !padded[start]) ++start;
    state->public_size = sizeof(padded) - start;
    if (state->public_size) memcpy(state->public_value, padded + start, state->public_size);
    state->initialized = state->public_size != 0;
    recovery_zero(padded, sizeof(padded)); recovery_zero(&public_value, sizeof(public_value));
    if (!state->initialized) { recovery_srp_free(state); return -1; }
    return 0;
}
int recovery_srp_begin(recovery_srp *state) {
    uint8_t seed[32];
    if (!state || recovery_random(seed, sizeof(seed))) return -1;
    int result = recovery_srp_begin_seed(state, seed);
    recovery_zero(seed, sizeof(seed)); return result;
}
#include "buffer.h"
static int hash_parts(uint8_t out[64], const void **parts, const size_t *sizes, size_t count) {
    recovery_buffer buffer = {0}; int result = -1;
    for (size_t i = 0; i < count; ++i) if (recovery_buffer_append(&buffer, parts[i], sizes[i])) goto done;
    result = recovery_sha512(buffer.data, buffer.size, out);
done:
    if (buffer.data) recovery_zero(buffer.data, buffer.capacity);
    recovery_buffer_free(&buffer); return result;
}
int recovery_srp_challenge(recovery_srp *state, const void *salt, size_t salt_size,
    const void *server_public, size_t server_size, const char code[6]) {
    if (!state) return -1;
    state->proved = 0;
    recovery_zero(state->proof, sizeof(state->proof));
    recovery_zero(state->expected_server_proof, sizeof(state->expected_server_proof));
    recovery_zero(state->shared_key, sizeof(state->shared_key));
    if (!state->initialized || !state->public_size || state->public_size > sizeof(state->public_value) ||
        !salt || !salt_size || salt_size > 64 ||
        !server_public || !server_size || server_size > 384 || !code) return -1;
    for (unsigned i = 0; i < 6; ++i) if (code[i] < '0' || code[i] > '9') return -1;
    recovery_bn n, b, g = {{5}}, k, u, x, gx, product, base, shared, zero = {{0}};
    uint8_t padded_g[384] = {0}, padded_a[384] = {0}, padded_b[384] = {0};
    uint8_t kh[64], uh[64], xh[64], inner[64], shared_bytes[384], exponent[129] = {0};
    uint32_t digits[129] = {0};
    int result = -1;
    recovery_bn_import(&n, recovery_srp_modulus, 384);
    recovery_bn_import(&b, server_public, server_size);
    if (!recovery_bn_compare(&b, &zero) || recovery_bn_compare(&b, &n) >= 0) goto done;
    padded_g[383] = 5;
    memcpy(padded_a + 384 - state->public_size, state->public_value, state->public_size);
    memcpy(padded_b + 384 - server_size, server_public, server_size);
    const void *parts[3] = {recovery_srp_modulus, padded_g}; size_t sizes[3] = {384,384};
    if (hash_parts(kh, parts, sizes, 2)) goto done;
    parts[0] = padded_a; parts[1] = padded_b;
    if (hash_parts(uh, parts, sizes, 2)) goto done;
    parts[0] = "Pair-Setup:"; sizes[0] = 11; parts[1] = code; sizes[1] = 6;
    if (hash_parts(inner, parts, sizes, 2)) goto done;
    parts[0] = salt; sizes[0] = salt_size; parts[1] = inner; sizes[1] = 64;
    if (hash_parts(xh, parts, sizes, 2)) goto done;
    recovery_bn_import(&k, kh, 64); recovery_bn_import(&u, uh, 64); recovery_bn_import(&x, xh, 64);
    if (!recovery_bn_compare(&u, &zero)) goto done;
    recovery_bn_mod_pow(&gx, &g, xh, 64, &n);
    recovery_bn_mod_mul(&product, &k, &gx, &n);
    recovery_bn_mod_sub(&base, &b, &product, &n);
    /* Exact non-modular exponent u*x+a, using base-256 multiplication. */
    for (size_t i = 0; i < 64; ++i)
        for (size_t j = 0; j < 64; ++j) digits[i+j] += (uint32_t)uh[63-i] * xh[63-j];
    for (size_t i = 0; i < 40; ++i) digits[i] += state->private_value[39-i];
    for (size_t i = 0; i < 128; ++i) { digits[i+1] += digits[i] >> 8; exponent[128-i] = (uint8_t)digits[i]; }
    exponent[0] = (uint8_t)digits[128];
    recovery_bn_mod_pow(&shared, &base, exponent, sizeof(exponent), &n);
    recovery_bn_export(&shared, shared_bytes);
    size_t offset = 0; while (offset < 384 && !shared_bytes[offset]) ++offset;
    if (offset == 384 || recovery_sha512(shared_bytes + offset, 384 - offset, state->shared_key)) goto done;
    uint8_t hn[64], hg[64], hi[64], mixed[64];
    const uint8_t generator_byte = 5;
    if (recovery_sha512(recovery_srp_modulus, 384, hn) ||
        recovery_sha512(&generator_byte, 1, hg) || recovery_sha512("Pair-Setup", 10, hi)) goto done;
    for (unsigned i = 0; i < 64; ++i) mixed[i] = hn[i] ^ hg[i];
    const void *proof_parts[] = {mixed, hi, salt, state->public_value, server_public, state->shared_key};
    const size_t proof_sizes[] = {64,64,salt_size,state->public_size,server_size,64};
    if (hash_parts(state->proof, proof_parts, proof_sizes, 6)) goto done;
    const void *server_parts[] = {state->public_value, state->proof, state->shared_key};
    const size_t server_sizes[] = {state->public_size,64,64};
    if (hash_parts(state->expected_server_proof, server_parts, server_sizes, 3)) goto done;
    state->proved = 1;
    result = 0;
done:
    recovery_zero(digits, sizeof(digits));
    recovery_zero(&x, sizeof(x)); recovery_zero(&gx, sizeof(gx)); recovery_zero(&product, sizeof(product));
    recovery_zero(&shared, sizeof(shared)); recovery_zero(xh, sizeof(xh)); recovery_zero(inner, sizeof(inner));
    recovery_zero(shared_bytes, sizeof(shared_bytes)); recovery_zero(exponent, sizeof(exponent));
    if (result) {
        recovery_zero(state->proof, sizeof(state->proof));
        recovery_zero(state->expected_server_proof, sizeof(state->expected_server_proof));
        recovery_zero(state->shared_key, sizeof(state->shared_key));
    }
    return result;
}

int recovery_srp_verify(recovery_srp *state, const void *proof, size_t size) {
    if (!state || !state->proved || !proof || size != 64) return -1;
    const uint8_t *p = proof;
    unsigned difference = 0;
    for (unsigned i = 0; i < 64; ++i) difference |= p[i] ^ state->expected_server_proof[i];
    if (difference) { recovery_srp_free(state); return -1; }
    return 0;
}
