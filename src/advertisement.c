#include "advertisement.h"
#include <string.h>
int recovery_manufacturer_parse(const void *data, size_t size, recovery_advertisement *out) {
    if (!out || (!data && size)) return -1;
    const uint8_t *p = data;
    if (size < 2 || p[0] != 0x4c || p[1] != 0) return 0;
    size_t offset = 2;
    while (offset < size) {
        if (size - offset < 2) return -1;
        uint8_t type = p[offset++];
        size_t length = p[offset++];
        if (length > size - offset) return -1;
        if (type == 0x0f && length >= 3 && p[offset + 1] == 0x25) {
            /* The binary requires five payload bytes when the high flag is set. */
            if ((p[offset] & 0x80) && length < 5) return -1;
            memset(out, 0, sizeof(*out));
            out->flags = p[offset];
            out->subtype = p[offset + 1];
            out->payload_length = (uint8_t)length;
            if (out->flags & 0x80) {
                out->has_identity = 1;
                memcpy(out->identity, p + offset + 2, 3);
            }
            return 1;
        }
        offset += length;
    }
    return 0;
}
int recovery_advertisement_parse(const void *data, size_t size, recovery_advertisement *out) {
    if (!out || (!data && size)) return -1;
    const uint8_t *p = data;
    recovery_advertisement candidate = {0};
    size_t offset = 0;
    int found = 0;
    while (offset < size) {
        size_t length = p[offset++];
        if (!length) break;
        if (length > size - offset) return -1;
        if (p[offset] == 0xff && length > 5) {
            int result = recovery_manufacturer_parse(p + offset + 1, length - 1, &candidate);
            if (result < 0) return -1;
            if (result) found = 1;
        }
        offset += length;
    }
    if (found) *out = candidate;
    return found;
}
