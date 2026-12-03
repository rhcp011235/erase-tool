#ifndef RECOVERY_WINDOWS_HCI_H
#define RECOVERY_WINDOWS_HCI_H
#include "windows_usb.h"
typedef void (*recovery_hci_event_callback)(void *context, const uint8_t *event, size_t size);
typedef struct {
    recovery_usb *usb;
    uint8_t pending[1024];
    size_t used;
} recovery_windows_hci;
int recovery_windows_hci_poll(recovery_windows_hci *hci, recovery_hci_event_callback callback, void *context);
/* Single reader only. Dispatches unrelated events while waiting for the matching response. */
int recovery_windows_hci_command(recovery_windows_hci *hci, uint16_t opcode, const void *parameters,
    size_t size, uint32_t timeout_ms, uint8_t *controller_status,
    recovery_hci_event_callback callback, void *context);
#endif
