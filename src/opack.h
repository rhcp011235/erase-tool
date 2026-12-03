#ifndef RECOVERY_OPACK_H
#define RECOVERY_OPACK_H
#include "buffer.h"
int recovery_opack_integer(recovery_buffer *out, int64_t value);
int recovery_opack_string(recovery_buffer *out, const char *value);
int recovery_opack_data(recovery_buffer *out, const void *value, size_t size);
int recovery_opack_bool(recovery_buffer *out, int value);
/* Fixed count containers only, as used by the recovered sender. */
int recovery_opack_array(recovery_buffer *out, size_t count);
int recovery_opack_dictionary(recovery_buffer *out, size_t count);
#endif
