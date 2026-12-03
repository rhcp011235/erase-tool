#ifndef RECOVERY_OPACK_DECODE_H
#define RECOVERY_OPACK_DECODE_H
#include <stddef.h>
#include <stdint.h>
typedef enum { OP_NULL, OP_BOOL, OP_INTEGER, OP_STRING, OP_DATA, OP_ARRAY, OP_DICTIONARY } recovery_value_type;
typedef struct recovery_value {
    recovery_value_type type;
    int64_t integer;
    const uint8_t *bytes; /* Borrows the input buffer. */
    size_t size;
    struct recovery_value **children;
    size_t count; /* Dictionary count is number of key/value pairs. */
} recovery_value;
/* Subset used by the recovered sender: scalar object references supported; floating-point tags unsupported. */
recovery_value *recovery_opack_decode(const void *data, size_t size);
void recovery_value_free(recovery_value *value);
const recovery_value *recovery_dictionary_get(const recovery_value *value, const char *key);
#endif
