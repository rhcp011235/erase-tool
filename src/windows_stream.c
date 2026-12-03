#include "windows_stream.h"
#include <string.h>
static int acl_send(void *context, const void *packet, size_t size) {
    recovery_windows_stream *state = context;
    return recovery_windows_channel_acl_write(state->channel, packet, size);
}
static int send_pdu(recovery_windows_stream *state, uint16_t cid, const void *data, size_t size) {
    return recovery_l2cap_send(state->channel->connection->peer.handle, cid, state->channel->acl_mtu,
                              data, size, acl_send, state);
}
static void received(void *context, uint16_t cid, const uint8_t *data, size_t size) {
    (void)cid;
    recovery_windows_stream *state = context;
    if (!state->receive_credits) { state->error = 1; return; }
    --state->receive_credits;
    int result = recovery_sdu_receive(&state->receiver, data, size);
    if (result < 0) { state->error = 1; return; }
    if (result == 1) {
        if (state->receiver.data.size > RECOVERY_FRAME_MAX + 4 - state->incoming.size ||
            recovery_buffer_append(&state->incoming, state->receiver.data.data, state->receiver.data.size)) {
            state->error = 1; return;
        }
    }
    if (state->receive_credits <= 16) {
        uint16_t cid_local = state->channel->channel.local_cid;
        uint8_t identifier = ++state->identifier;
        if (!identifier) identifier = ++state->identifier;
        uint8_t credit[] = {0x16, identifier, 4, 0, (uint8_t)cid_local, (uint8_t)(cid_local >> 8), 16, 0};
        if (send_pdu(state, 5, credit, sizeof(credit))) state->error = 1;
        else state->receive_credits += 16;
    }
}
static int poll(recovery_windows_stream *state) {
    if (state->error || !state->channel->channel.open) return -1;
    return recovery_windows_channel_poll(state->channel);
}
static int read_exact(void *context, void *bytes, size_t size) {
    recovery_windows_stream *state = context;
    if ((!bytes && size) || size > RECOVERY_FRAME_MAX + 4) return -1;
    ULONGLONG start = GetTickCount64();
    while (state->incoming.size < size) {
        if (poll(state)) return -1;
        if (GetTickCount64() - start >= state->timeout_ms) { SetLastError(ERROR_TIMEOUT); return -1; }
    }
    if (state->error) return -1;
    if (size) memcpy(bytes, state->incoming.data, size);
    if (state->incoming.size > size) memmove(state->incoming.data, state->incoming.data + size, state->incoming.size - size);
    state->incoming.size -= size;
    return 0;
}
static int write_exact(void *context, void *bytes, size_t size) {
    recovery_windows_stream *state = context;
    if ((!bytes && size) || size > RECOVERY_FRAME_MAX + 4) return -1;
    size_t offset = 0;
    ULONGLONG start = GetTickCount64();
    recovery_buffer packet = {0};
    while (offset < size) {
        size_t length = size - offset;
        if (length > state->channel->channel.peer_mtu) length = state->channel->channel.peer_mtu;
        recovery_sdu_sender sender = {(const uint8_t *)bytes + offset, length, 0, 0, 0};
        int next;
        while ((next = recovery_sdu_next(&sender, state->channel->channel.peer_mps, &packet)) == 1) {
            int credit;
            while ((credit = recovery_channel_take_credit(&state->channel->channel)) == 0) {
                if (poll(state) || GetTickCount64() - start >= state->timeout_ms) goto fail;
            }
            if (credit < 0 || state->error || send_pdu(state, state->channel->channel.remote_cid, packet.data, packet.size)) goto fail;
        }
        if (next < 0) goto fail;
        offset += length;
    }
    recovery_buffer_free(&packet); return 0;
fail:
    recovery_buffer_free(&packet); state->error = 1; return -1;
}
int recovery_windows_stream_init(recovery_windows_stream *state, recovery_windows_channel *channel,
    uint32_t timeout_ms, recovery_stream *stream) {
    if (!state || !channel || !channel->channel.open || !timeout_ms || !stream) return -1;
    memset(state, 0, sizeof(*state));
    state->channel = channel; state->timeout_ms = timeout_ms; state->receive_credits = 32;
    state->receiver.mtu = 2048; state->receiver.mps = 247;
    channel->receive = received; channel->receive_context = state;
    stream->context = state; stream->read_exact = read_exact; stream->write_exact = write_exact;
    return 0;
}
void recovery_windows_stream_free(recovery_windows_stream *state) {
    if (!state) return;
    if (state->channel && state->channel->receive_context == state) {
        state->channel->receive = NULL; state->channel->receive_context = NULL;
    }
    recovery_sdu_free(&state->receiver); recovery_buffer_free(&state->incoming);
    state->channel = NULL;
}
