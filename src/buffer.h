#ifndef RECOVERY_BUFFER_H
#define RECOVERY_BUFFER_H
#include <stddef.h>
#include <stdint.h>
typedef struct { uint8_t *data; size_t size, capacity; int error; } recovery_buffer;
void recovery_buffer_free(recovery_buffer *b);
int recovery_buffer_append(recovery_buffer *b, const void *data, size_t size);
int recovery_tlv_append(recovery_buffer *b, uint8_t tag, const void *data, size_t size);
/* 1: found, 0: absent, -1: malformed or allocation failure. Output must be empty. */
int recovery_tlv_find(const void *data, size_t size, uint8_t tag, recovery_buffer *out);
#endif
