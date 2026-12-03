#include "opack.h"
#include <string.h>
#include <limits.h>

static int byte(recovery_buffer *out, uint8_t value) {
    return recovery_buffer_append(out, &value, 1);
}
int recovery_opack_integer(recovery_buffer *out, int64_t value) {
    if (value >= -1 && value <= 39) return byte(out, (uint8_t)(value + 8));
    unsigned count;
    uint8_t tag;
    if (value >= INT8_MIN && value <= INT8_MAX) { count = 1; tag = 0x30; }
    else if (value >= INT16_MIN && value <= INT16_MAX) { count = 2; tag = 0x31; }
    else if (value >= INT32_MIN && value <= INT32_MAX) { count = 4; tag = 0x32; }
    else { count = 8; tag = 0x33; }
    if (byte(out, tag)) return -1;
    uint64_t bits = (uint64_t)value;
    for (unsigned i = 0; i < count; ++i)
        if (byte(out, (uint8_t)(bits >> (8 * i)))) return -1;
    return 0;
}
static int sized(recovery_buffer *out, const void *value, size_t size,
                 uint8_t short_base, uint8_t length8, uint8_t length16) {
    if ((!value && size) || size > UINT16_MAX) return -1;
    if (size <= 32) {
        if (byte(out, (uint8_t)(short_base + size))) return -1;
    } else if (size <= UINT8_MAX) {
        if (byte(out, length8) || byte(out, (uint8_t)size)) return -1;
    } else {
        if (byte(out, length16) || byte(out, (uint8_t)size) ||
            byte(out, (uint8_t)(size >> 8))) return -1;
    }
    return recovery_buffer_append(out, value, size);
}
int recovery_opack_string(recovery_buffer *out, const char *value) {
    if (!value) return -1;
    return sized(out, value, strlen(value), 0x40, 0x61, 0x62);
}
int recovery_opack_data(recovery_buffer *out, const void *value, size_t size) {
    return sized(out, value, size, 0x70, 0x91, 0x92);
}
int recovery_opack_bool(recovery_buffer *out, int value) {
    return byte(out, value ? 1 : 2);
}
int recovery_opack_array(recovery_buffer *out, size_t count) {
    return count < 15 ? byte(out, (uint8_t)(0xd0 + count)) : -1;
}
int recovery_opack_dictionary(recovery_buffer *out, size_t count) {
    return count < 15 ? byte(out, (uint8_t)(0xe0 + count)) : -1;
}
