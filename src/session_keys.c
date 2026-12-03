#include "session_keys.h"
#include "crypto.h"
#include <string.h>
int recovery_session_keys_init(recovery_session_keys *keys, const uint8_t shared_key[64]) {
    if (!keys || !shared_key) return -1;
    memset(keys, 0, sizeof(*keys));
    /* The PE passes exactly 18 label bytes, without the trailing zero. */
    static const char client[] = "ClientEncrypt-main";
    static const char server[] = "ServerEncrypt-main";
    if (recovery_hkdf512(shared_key, 64, NULL, 0, client, sizeof(client) - 1, keys->encrypt, 32) ||
        recovery_hkdf512(shared_key, 64, NULL, 0, server, sizeof(server) - 1, keys->decrypt, 32)) {
        recovery_session_keys_free(keys); return -1;
    }
    return 0;
}
void recovery_session_keys_free(recovery_session_keys *keys) {
    if (keys) recovery_zero(keys, sizeof(*keys));
}
