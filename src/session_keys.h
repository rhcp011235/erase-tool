#ifndef RECOVERY_SESSION_KEYS_H
#define RECOVERY_SESSION_KEYS_H
#include <stdint.h>
typedef struct {
    uint8_t encrypt[32], decrypt[32];
    uint8_t send_nonce[12], receive_nonce[12];
} recovery_session_keys;
int recovery_session_keys_init(recovery_session_keys *keys, const uint8_t shared_key[64]);
void recovery_session_keys_free(recovery_session_keys *keys);
#endif
