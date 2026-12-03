#ifndef RECOVERY_L2CAP_H
#define RECOVERY_L2CAP_H
#include "buffer.h"
typedef int (*recovery_acl_sender)(void *context, const void *packet, size_t size);
int recovery_l2cap_send(uint16_t handle, uint16_t cid, uint16_t acl_mtu,
    const void *payload, size_t size, recovery_acl_sender send, void *context);
int recovery_l2cap_connect_request(uint8_t identifier, uint16_t psm, uint16_t source_cid,
    uint16_t mtu, uint16_t mps, uint16_t credits, uint8_t out[14]);
typedef struct {
    recovery_buffer pdu;
    size_t expected;
    uint16_t handle;
} recovery_acl_reassembler;
typedef void (*recovery_l2cap_receiver)(void *context, uint16_t cid, const uint8_t *payload, size_t size);
/* Input is one complete HCI ACL packet, without an H4 packet-type byte. */
int recovery_acl_receive(recovery_acl_reassembler *state, const void *packet, size_t size,
    recovery_l2cap_receiver receive, void *context);
void recovery_acl_reassembler_free(recovery_acl_reassembler *state);
#endif
