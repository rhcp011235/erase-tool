#ifndef RECOVERY_HCI_H
#define RECOVERY_HCI_H
#include <stddef.h>
#include <stdint.h>
int recovery_hci_encode(uint16_t opcode, const void *parameters, size_t size, uint8_t packet[258], size_t *packet_size);
/* 1: matching command response; 0: unrelated; -1: malformed. Return data borrows event. */
int recovery_hci_response(const void *event, size_t size, uint16_t opcode,
                         uint8_t *status, const uint8_t **data, size_t *data_size);
/* Addresses use controller byte order (least significant byte first). */
int recovery_hci_create_connection(const uint8_t address[6], uint8_t address_type, uint8_t out[25]);
typedef struct {
    uint8_t status, role, address_type, address[6];
    uint16_t handle, interval, latency, supervision_timeout;
} recovery_hci_connection;
int recovery_hci_connection_complete(const void *event, size_t size, recovery_hci_connection *out);
#endif
