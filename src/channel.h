#ifndef RECOVERY_CHANNEL_H
#define RECOVERY_CHANNEL_H
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint16_t local_cid, remote_cid, peer_mtu, peer_mps, credits, result;
    uint8_t identifier;
    int waiting, open;
} recovery_channel;
void recovery_channel_begin(recovery_channel *channel, uint8_t identifier, uint16_t local_cid);
/* Handles connection response and credit indications. 1 handled, 0 unrelated, -1 invalid. */
int recovery_channel_signal(recovery_channel *channel, const void *data, size_t size);
/* Returns 1 if a packet may be sent, 0 while waiting for credit, -1 if closed. */
int recovery_channel_take_credit(recovery_channel *channel);
#endif
