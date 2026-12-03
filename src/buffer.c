#include "buffer.h"
#include <stdlib.h>
#include <string.h>

void recovery_buffer_free(recovery_buffer *b) {
    if (!b) return;
    free(b->data);
    memset(b, 0, sizeof(*b));
}
int recovery_buffer_append(recovery_buffer *b, const void *data, size_t size) {
    if (!b || b->error) return -1;
    if ((!data && size) || size > SIZE_MAX - b->size) { b->error = 1; return -1; }
    size_t needed = b->size + size;
    if (needed > b->capacity) {
        size_t capacity = b->capacity ? b->capacity : 256;
        while (capacity < needed) {
            if (capacity > SIZE_MAX / 2) { capacity = needed; break; }
            capacity *= 2;
        }
        void *p = realloc(b->data, capacity);
        if (!p) { b->error = 1; return -1; }
        b->data = p;
        b->capacity = capacity;
    }
    if (size) memcpy(b->data + b->size, data, size);
    b->size = needed;
    return 0;
}
int recovery_tlv_append(recovery_buffer *b, uint8_t tag, const void *data, size_t size) {
    if (!data && size) { if (b) b->error = 1; return -1; }
    const uint8_t *bytes = data;
    size_t offset = 0;
    do {
        size_t length = size - offset;
        if (length > 255) length = 255;
        uint8_t header[2] = {tag, (uint8_t)length};
        if (recovery_buffer_append(b, header, 2) ||
            recovery_buffer_append(b, length ? bytes + offset : NULL, length)) return -1;
        offset += length;
    } while (offset < size);
    return 0;
}
int recovery_tlv_find(const void *data, size_t size, uint8_t tag, recovery_buffer *out) {
    if (!out || out->data || out->size || out->capacity || out->error || (!data && size)) return -1;
    const uint8_t *bytes = data;
    size_t offset = 0;
    int found = 0;
    while (offset < size) {
        if (size - offset < 2) goto fail;
        uint8_t current = bytes[offset++];
        size_t length = bytes[offset++];
        if (length > size - offset) goto fail;
        if (current == tag) {
            if (recovery_buffer_append(out, bytes + offset, length)) goto fail;
            found = 1;
        }
        offset += length;
    }
    return found;
fail:
    recovery_buffer_free(out);
    return -1;
}
