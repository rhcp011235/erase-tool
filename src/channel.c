#include "channel.h"
#include <string.h>
static uint16_t word(const uint8_t *p) { return (uint16_t)(p[0] | (uint16_t)p[1] << 8); }
void recovery_channel_begin(recovery_channel *channel, uint8_t identifier, uint16_t local_cid) {
    if (!channel) return;
    memset(channel, 0, sizeof(*channel));
    channel->local_cid = local_cid;
    channel->identifier = identifier;
    channel->waiting = identifier && local_cid >= 0x40;
}
int recovery_channel_signal(recovery_channel *channel, const void *data, size_t size) {
    if (!channel || (!data && size)) return -1;
    const uint8_t *p = data;
    size_t offset = 0;
    int handled = 0;
    while (offset < size) {
        if (size - offset < 4) return -1;
        uint8_t code = p[offset], identifier = p[offset + 1];
        size_t length = word(p + offset + 2);
        offset += 4;
        if (!identifier || length > size - offset) return -1;
        const uint8_t *body = p + offset;
        if (code == 0x15 && channel->waiting && identifier == channel->identifier) {
            if (length != 10) return -1;
            uint16_t result = word(body + 8);
            if (!result && (word(body) < 0x40 || word(body + 2) < 23 || word(body + 4) < 23)) return -1;
            channel->waiting = 0; channel->result = result;
            channel->open = result == 0;
            if (channel->open) {
                channel->remote_cid = word(body);
                channel->peer_mtu = word(body + 2);
                channel->peer_mps = word(body + 4);
                channel->credits = word(body + 6);
            }
            handled = 1;
        } else if (code == 0x06 && channel->open) {
            if (length != 4) return -1;
            if (word(body) == channel->local_cid && word(body + 2) == channel->remote_cid) {
                channel->open = 0;
                handled = 1;
            }
        } else if (code == 0x16 && channel->open) {
            if (length != 4) return -1;
            if (word(body) == channel->remote_cid) {
                unsigned credits = (unsigned)channel->credits + word(body + 2);
                if (credits > UINT16_MAX) { channel->open = 0; return -1; }
                channel->credits = (uint16_t)credits;
                handled = 1;
            }
        }
        offset += length;
    }
    return handled;
}
int recovery_channel_take_credit(recovery_channel *channel) {
    if (!channel || !channel->open) return -1;
    if (!channel->credits) return 0;
    --channel->credits;
    return 1;
}
