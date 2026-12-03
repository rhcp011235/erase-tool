#include "hci.h"
#include <string.h>
int recovery_hci_encode(uint16_t opcode, const void *parameters, size_t size, uint8_t packet[258], size_t *packet_size) {
    if (!packet || !packet_size || (!parameters && size) || size > 255) return -1;
    packet[0] = (uint8_t)opcode; packet[1] = (uint8_t)(opcode >> 8); packet[2] = (uint8_t)size;
    if (size) memcpy(packet + 3, parameters, size);
    *packet_size = size + 3;
    return 0;
}
int recovery_hci_response(const void *event, size_t size, uint16_t opcode,
                         uint8_t *status, const uint8_t **data, size_t *data_size) {
    if (!event || !status || !data || !data_size || size < 2) return -1;
    const uint8_t *p = event;
    if (size != (size_t)p[1] + 2) return -1;
    if (p[0] == 0x0e) {
        if (size < 6) return -1;
        if (((uint16_t)p[3] | (uint16_t)p[4] << 8) != opcode) return 0;
        *status = p[5]; *data = p + 6; *data_size = size - 6;
        return 1;
    }
    if (p[0] == 0x0f) {
        if (size != 6) return -1;
        if (((uint16_t)p[4] | (uint16_t)p[5] << 8) != opcode) return 0;
        *status = p[2]; *data = NULL; *data_size = 0;
        return 1;
    }
    return 0;
}
static uint16_t le16_read(const uint8_t *p) { return (uint16_t)(p[0] | (uint16_t)p[1] << 8); }
int recovery_hci_create_connection(const uint8_t address[6], uint8_t address_type, uint8_t out[25]) {
    if (!address || !out || address_type > 1) return -1;
    memset(out, 0, 25);
    out[0] = 0x60; /* scan interval */
    out[2] = 0x30; /* scan window */
    out[5] = address_type;
    memcpy(out + 6, address, 6);
    out[13] = 0x18; /* minimum connection interval */
    out[15] = 0x28; /* maximum connection interval */
    out[19] = 0x90; out[20] = 1; /* supervision timeout 400 */
    return 0;
}
int recovery_hci_connection_complete(const void *event, size_t size, recovery_hci_connection *out) {
    if (!event || !out || size < 2) return -1;
    const uint8_t *p = event;
    if ((size_t)p[1] + 2 != size) return -1;
    if (p[0] != 0x3e) return 0;
    if (size < 3) return -1;
    if (p[2] != 1 && p[2] != 0x0a) return 0;
    size_t timing = p[2] == 1 ? 14 : 26;
    if (size != timing + 7) return -1;
    memset(out, 0, sizeof(*out));
    out->status = p[3];
    out->handle = le16_read(p + 4);
    out->role = p[6]; out->address_type = p[7];
    memcpy(out->address, p + 8, 6);
    out->interval = le16_read(p + timing);
    out->latency = le16_read(p + timing + 2);
    out->supervision_timeout = le16_read(p + timing + 4);
    return 1;
}
