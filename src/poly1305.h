#ifndef RECOVERY_POLY1305_H
#define RECOVERY_POLY1305_H
#include <stddef.h>
#include <stdint.h>
int recovery_poly1305(const uint8_t key[32], const void *data, size_t size, uint8_t tag[16]);
#endif
