#include "framing.h"
#include "opack.h"
#include <stdlib.h>

int recovery_frame_read(recovery_stream *stream, uint8_t *type, recovery_buffer *payload) {
    if (!stream || !stream->read_exact || !type || !payload || payload->data ||
        payload->size || payload->capacity || payload->error) return -1;
    uint8_t header[4];
    if (stream->read_exact(stream->context, header, sizeof(header))) return -1;
    size_t size = ((size_t)header[1] << 16) | ((size_t)header[2] << 8) | header[3];
    if (size > RECOVERY_FRAME_MAX) return -1;
    if (size) {
        payload->data = malloc(size);
        if (!payload->data) return -1;
        payload->capacity = size;
        if (stream->read_exact(stream->context, payload->data, size)) {
            recovery_buffer_free(payload);
            return -1;
        }
        payload->size = size;
    }
    *type = header[0];
    return 0;
}
int recovery_frame_write(recovery_stream *stream, uint8_t type, const void *payload, size_t size) {
    if (!stream || !stream->write_exact || (!payload && size) || size > RECOVERY_FRAME_MAX) return -1;
    uint8_t header[4] = {type, (uint8_t)(size >> 16), (uint8_t)(size >> 8), (uint8_t)size};
    if (stream->write_exact(stream->context, header, sizeof(header))) return -1;
    return size ? stream->write_exact(stream->context, (void *)payload, size) : 0;
}
int recovery_pair_frame_write(recovery_stream *stream, uint8_t type, const void *tlv, size_t size) {
    if ((!tlv && size) || size > 65535) return -1;
    recovery_buffer payload = {0};
    int result = recovery_opack_dictionary(&payload, 1);
    if (!result) result = recovery_opack_string(&payload, "_pd");
    if (!result) result = recovery_opack_data(&payload, tlv, size);
    if (!result) result = recovery_frame_write(stream, type, payload.data, payload.size);
    recovery_buffer_free(&payload);
    return result;
}
