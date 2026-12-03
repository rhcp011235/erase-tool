#include "opack_decode.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    const uint8_t *p; size_t size, offset, nodes;
    recovery_value objects[256]; size_t object_count;
} cursor;
void recovery_value_free(recovery_value *v) {
    if (!v) return;
    size_t n = v->type == OP_DICTIONARY ? v->count * 2 : v->count;
    for (size_t i = 0; i < n; ++i) recovery_value_free(v->children[i]);
    free(v->children);
    free(v);
}
static int number(cursor *c, unsigned width, uint64_t *result) {
    if (width > c->size - c->offset) return -1;
    *result = 0;
    for (unsigned i = 0; i < width; ++i) *result |= (uint64_t)c->p[c->offset++] << (i * 8);
    return 0;
}
static recovery_value *parse(cursor *c, unsigned depth) {
    if (depth > 16 || c->offset == c->size || ++c->nodes > 65536) return NULL;
    unsigned tag = c->p[c->offset++];
    recovery_value *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    if (tag == 4) v->type = OP_NULL;
    else if (tag == 1 || tag == 2) { v->type = OP_BOOL; v->integer = tag == 1; }
    else if (tag >= 7 && tag <= 47) { v->type = OP_INTEGER; v->integer = (int64_t)tag - 8; }
    else if (tag >= 0x30 && tag <= 0x33) {
        static const unsigned widths[4] = {1,2,4,8};
        unsigned width = widths[tag - 0x30];
        uint64_t bits;
        if (number(c, width, &bits)) goto fail;
        if (width >= 1 && width < 8 && (bits & (UINT64_C(1) << (width * 8 - 1))))
            bits |= UINT64_MAX << (width * 8);
        v->type = OP_INTEGER;
        memcpy(&v->integer, &bits, sizeof(bits));
    } else if ((tag >= 0x40 && tag <= 0x64) || (tag >= 0x70 && tag <= 0x94)) {
        unsigned base = tag < 0x70 ? 0x40 : 0x70;
        uint64_t length = tag - base;
        if (length > 32 && number(c, 1u << (tag - base - 33), &length)) goto fail;
        if (length > c->size - c->offset) goto fail;
        v->type = base == 0x40 ? OP_STRING : OP_DATA;
        v->bytes = c->p + c->offset;
        v->size = (size_t)length;
        c->offset += v->size;
    } else if (tag >= 0xa0 && tag <= 0xc4) {
        uint64_t index = tag - 0xa0;
        if (tag >= 0xc1 && number(c, tag - 0xc0, &index)) goto fail;
        if (index >= c->object_count) goto fail;
        *v = c->objects[index];
        return v;
    } else if (tag >= 0xd0 && tag <= 0xef) {
        v->type = tag >= 0xe0 ? OP_DICTIONARY : OP_ARRAY;
        size_t expected = tag & 15, factor = v->type == OP_DICTIONARY ? 2 : 1;
        while (expected == 15 || v->count < expected) {
            if (expected == 15 && c->offset < c->size && c->p[c->offset] == 3) { ++c->offset; return v; }
            recovery_value *pair[2] = {0};
            for (size_t i = 0; i < factor; ++i) {
                pair[i] = parse(c, depth + 1);
                if (!pair[i]) { recovery_value_free(pair[0]); goto fail; }
            }
            size_t n = (v->count + 1) * factor;
            recovery_value **children = realloc(v->children, n * sizeof(*children));
            if (!children) { recovery_value_free(pair[0]); recovery_value_free(pair[1]); goto fail; }
            v->children = children;
            for (size_t i = 0; i < factor; ++i) children[v->count * factor + i] = pair[i];
            ++v->count;
        }
    } else goto fail;
    /* The recovered decoder caches extended integers, nonempty strings,
       and byte strings of at least two bytes, up to 256 entries per message. */
    if (c->object_count < 256 &&
        ((tag >= 0x30 && tag <= 0x33) ||
         (v->type == OP_STRING && v->size) || (v->type == OP_DATA && v->size >= 2)))
        c->objects[c->object_count++] = *v;
    return v;
fail:
    recovery_value_free(v);
    return NULL;
}
recovery_value *recovery_opack_decode(const void *data, size_t size) {
    if (!data || !size) return NULL;
    cursor c = {0};
    c.p = data; c.size = size;
    recovery_value *v = parse(&c, 0);
    if (c.offset != size) { recovery_value_free(v); return NULL; }
    return v;
}
const recovery_value *recovery_dictionary_get(const recovery_value *v, const char *key) {
    if (!v || v->type != OP_DICTIONARY || !key) return NULL;
    size_t length = strlen(key);
    for (size_t i = 0; i < v->count; ++i) {
        const recovery_value *k = v->children[i * 2];
        if (k->type == OP_STRING && k->size == length && !memcmp(k->bytes, key, length)) return v->children[i * 2 + 1];
    }
    return NULL;
}
