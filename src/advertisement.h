#ifndef RECOVERY_ADVERTISEMENT_H
#define RECOVERY_ADVERTISEMENT_H
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint8_t flags, subtype, payload_length;
    int has_identity;
    uint8_t identity[3];
} recovery_advertisement;
/* 1: matching candidate, 0: no match, -1: malformed. Not proof of device identity. */
int recovery_manufacturer_parse(const void *data, size_t size, recovery_advertisement *out);
int recovery_advertisement_parse(const void *data, size_t size, recovery_advertisement *out);
#endif
