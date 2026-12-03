#ifndef RECOVERY_FRAMING_H
#define RECOVERY_FRAMING_H
#include "buffer.h"
#define RECOVERY_FRAME_MAX 262144u
/* Callbacks transfer exactly size bytes and return zero on success. */
typedef int (*recovery_transfer)(void *context, void *bytes, size_t size);
typedef struct {
    void *context;
    recovery_transfer read_exact;
    recovery_transfer write_exact;
} recovery_stream;
int recovery_frame_read(recovery_stream *stream, uint8_t *type, recovery_buffer *payload);
int recovery_frame_write(recovery_stream *stream, uint8_t type, const void *payload, size_t size);
int recovery_pair_frame_write(recovery_stream *stream, uint8_t type, const void *tlv, size_t size);
#endif
