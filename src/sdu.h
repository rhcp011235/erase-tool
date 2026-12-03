#ifndef RECOVERY_SDU_H
#define RECOVERY_SDU_H
#include "buffer.h"
typedef struct {
    recovery_buffer data;
    size_t expected;
    uint16_t mtu, mps;
    int active;
} recovery_sdu_receiver;
/* Returns 1 for a completed SDU, 0 for a pending SDU, -1 for invalid input.
   A completed SDU is borrowed from state->data until the next call. */
int recovery_sdu_receive(recovery_sdu_receiver *state, const void *packet, size_t size);
void recovery_sdu_free(recovery_sdu_receiver *state);
typedef struct { const uint8_t *data; size_t size, offset; int started, done; } recovery_sdu_sender;
/* Caller waits for and consumes one channel credit before transmitting each packet. */
int recovery_sdu_next(recovery_sdu_sender *state, uint16_t mps, recovery_buffer *packet);
#endif
