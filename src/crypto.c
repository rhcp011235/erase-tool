#include "crypto.h"
#include <limits.h>
void recovery_zero(void *data, size_t size) {
    volatile uint8_t *p = data;
    while (size--) *p++ = 0;
}
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
int recovery_random(void *out, size_t size) {
    if ((!out && size) || size > ULONG_MAX) return -1;
    return BCryptGenRandom(NULL, out, (ULONG)size, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ? -1 : 0;
}
static int digest(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[64], int hmac) {
    if ((!data && size) || (!key && key_size) || !out || key_size > ULONG_MAX) return -1;
    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    int result = -1;
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA512_ALGORITHM, NULL, hmac ? BCRYPT_ALG_HANDLE_HMAC_FLAG : 0) < 0) goto done;
    if (BCryptCreateHash(algorithm, &hash, NULL, 0, (PUCHAR)key, (ULONG)key_size, 0) < 0) goto done;
    const uint8_t *p = data;
    while (size) {
        ULONG count = size > ULONG_MAX ? ULONG_MAX : (ULONG)size;
        if (BCryptHashData(hash, (PUCHAR)p, count, 0) < 0) goto done;
        p += count; size -= count;
    }
    if (BCryptFinishHash(hash, out, 64, 0) >= 0) result = 0;
done:
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    return result;
}
int recovery_sha512(const void *data, size_t size, uint8_t out[64]) { return digest(NULL, 0, data, size, out, 0); }
int recovery_hmac512(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[64]) {
    return digest(key, key_size, data, size, out, 1);
}
#elif defined(__APPLE__)
#include <Security/SecRandom.h>
int recovery_random(void *out, size_t size) {
    if (!out && size) return -1;
    return SecRandomCopyBytes(kSecRandomDefault, size, out) == errSecSuccess ? 0 : -1;
}
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
int recovery_sha512(const void *data, size_t size, uint8_t out[64]) {
    if ((!data && size) || !out) return -1;
    CC_SHA512_CTX context;
    if (!CC_SHA512_Init(&context)) return -1;
    const uint8_t *p = data;
    while (size) {
        CC_LONG count = size > UINT_MAX ? UINT_MAX : (CC_LONG)size;
        if (!CC_SHA512_Update(&context, p, count)) { recovery_zero(&context, sizeof(context)); return -1; }
        p += count; size -= count;
    }
    int result = CC_SHA512_Final(out, &context) ? 0 : -1;
    recovery_zero(&context, sizeof(context)); return result;
}
int recovery_hmac512(const void *key, size_t key_size, const void *data, size_t size, uint8_t out[64]) {
    if ((!key && key_size) || (!data && size) || !out) return -1;
    CCHmac(kCCHmacAlgSHA512, key, key_size, data, size, out); return 0;
}
#else
#error Unsupported crypto backend
#endif
#include <string.h>
int recovery_hkdf512(const void *key, size_t key_size, const void *salt, size_t salt_size,
    const void *info, size_t info_size, void *out, size_t out_size) {
    if ((!key && key_size) || (!salt && salt_size) || (!info && info_size) ||
        (!out && out_size) || info_size > 256 || out_size > 255 * 64) return -1;
    uint8_t zero[64] = {0}, prk[64], block[64] = {0}, input[321];
    uint8_t *destination = out;
    int result = -1;
    if (!salt_size) { salt = zero; salt_size = sizeof(zero); }
    if (recovery_hmac512(salt, salt_size, key, key_size, prk)) goto done;
    size_t offset = 0, previous = 0;
    unsigned counter = 1;
    while (offset < out_size) {
        if (previous) memcpy(input, block, previous);
        if (info_size) memcpy(input + previous, info, info_size);
        input[previous + info_size] = (uint8_t)counter++;
        if (recovery_hmac512(prk, sizeof(prk), input, previous + info_size + 1, block)) goto done;
        size_t count = out_size - offset;
        if (count > sizeof(block)) count = sizeof(block);
        memcpy(destination + offset, block, count);
        offset += count; previous = sizeof(block);
    }
    result = 0;
done:
    recovery_zero(prk, sizeof(prk)); recovery_zero(block, sizeof(block)); recovery_zero(input, sizeof(input));
    if (result && out_size) recovery_zero(out, out_size);
    return result;
}
