#include "sdu.h"
int recovery_sdu_receive(recovery_sdu_receiver *state, const void *packet, size_t size) {
    if (!state || (!packet && size) || state->mtu < 23 || state->mps < 23 || size > state->mps) return -1;
    const uint8_t *p = packet;
    if (!state->active) {
        state->data.size = 0;
        if (size < 2) return -1;
        state->expected = (size_t)p[0] | (size_t)p[1] << 8;
        if (state->expected > state->mtu) return -1;
        state->active = 1;
        p += 2; size -= 2;
    }
    if (state->data.size > state->expected || size > state->expected - state->data.size ||
        recovery_buffer_append(&state->data, p, size)) {
        recovery_sdu_free(state); return -1;
    }
    if (state->data.size == state->expected) { state->active = 0; return 1; }
    return 0;
}
void recovery_sdu_free(recovery_sdu_receiver *state) {
    if (!state) return;
    recovery_buffer_free(&state->data);
    state->expected = 0; state->active = 0;
}
int recovery_sdu_next(recovery_sdu_sender *state, uint16_t mps, recovery_buffer *packet) {
    if (!state || !packet || state->size > UINT16_MAX || (!state->data && state->size) ||
        state->offset > state->size || mps < 23 || packet->error) return -1;
    if (state->done) return 0;
    packet->size = 0;
    size_t capacity = mps;
    if (!state->started) {
        uint8_t header[2] = {(uint8_t)state->size, (uint8_t)(state->size >> 8)};
        if (recovery_buffer_append(packet, header, 2)) return -1;
        capacity -= 2;
    }
    size_t length = state->size - state->offset;
    if (length > capacity) length = capacity;
    if (recovery_buffer_append(packet, length ? state->data + state->offset : NULL, length)) return -1;
    state->offset += length; state->started = 1;
    state->done = state->offset == state->size;
    return 1;
}
