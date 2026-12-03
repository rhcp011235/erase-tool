#include "l2cap.h"
#include <stdlib.h>
#include <string.h>
static void le16(uint8_t *p, uint16_t n) { p[0] = (uint8_t)n; p[1] = (uint8_t)(n >> 8); }
int recovery_l2cap_connect_request(uint8_t identifier, uint16_t psm, uint16_t source_cid,
    uint16_t mtu, uint16_t mps, uint16_t credits, uint8_t out[14]) {
    if (!out || !identifier || !psm || source_cid < 0x40 || mtu < 23 || mps < 23) return -1;
    out[0] = 0x14; out[1] = identifier; le16(out + 2, 10);
    le16(out + 4, psm); le16(out + 6, source_cid);
    le16(out + 8, mtu); le16(out + 10, mps); le16(out + 12, credits);
    return 0;
}
int recovery_l2cap_send(uint16_t handle, uint16_t cid, uint16_t acl_mtu,
    const void *payload, size_t size, recovery_acl_sender send, void *context) {
    if (handle > 0x0eff || !cid || acl_mtu < 4 || !send || (!payload && size) || size > UINT16_MAX) return -1;
    uint8_t *pdu = malloc(size + 4), *packet = malloc((size_t)acl_mtu + 4);
    if (!pdu || !packet) { free(pdu); free(packet); return -1; }
    le16(pdu, (uint16_t)size); le16(pdu + 2, cid);
    if (size) memcpy(pdu + 4, payload, size);
    size_t offset = 0;
    int result = 0;
    while (offset < size + 4) {
        size_t length = size + 4 - offset;
        if (length > acl_mtu) length = acl_mtu;
        /* PB=0 for the first fragment, PB=1 for continuation, as in the PE. */
        le16(packet, (uint16_t)(handle | (offset ? 0x1000 : 0)));
        le16(packet + 2, (uint16_t)length);
        memcpy(packet + 4, pdu + offset, length);
        if (send(context, packet, length + 4)) { result = -1; break; }
        offset += length;
    }
    free(packet); free(pdu); return result;
}
static uint16_t read16(const uint8_t *p) { return (uint16_t)(p[0] | (uint16_t)p[1] << 8); }
void recovery_acl_reassembler_free(recovery_acl_reassembler *state) {
    if (!state) return;
    recovery_buffer_free(&state->pdu);
    state->expected = 0;
}
int recovery_acl_receive(recovery_acl_reassembler *state, const void *packet, size_t size,
    recovery_l2cap_receiver receive, void *context) {
    if (!state || !packet || size < 4) return -1;
    const uint8_t *p = packet;
    uint16_t flags = read16(p);
    size_t length = read16(p + 2);
    if (length != size - 4 || (flags & 0xc000)) goto fail;
    if ((flags & 0xfff) != state->handle) return 0;
    unsigned boundary = (flags >> 12) & 3;
    if (boundary == 0 || boundary == 2) {
        if (length < 4 || state->expected) goto fail;
        state->expected = (size_t)read16(p + 4) + 4;
    } else if (boundary != 1 || !state->expected) goto fail;
    if (state->pdu.size > state->expected || length > state->expected - state->pdu.size) goto fail;
    if (recovery_buffer_append(&state->pdu, p + 4, length)) goto fail;
    if (state->pdu.size == state->expected) {
        uint16_t cid = read16(state->pdu.data + 2);
        if (!cid) goto fail;
        if (receive) receive(context, cid, state->pdu.data + 4, state->pdu.size - 4);
        state->pdu.size = 0;
        state->expected = 0;
    }
    return 0;
fail:
    recovery_acl_reassembler_free(state);
    return -1;
}
