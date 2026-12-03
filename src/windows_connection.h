#ifndef RECOVERY_WINDOWS_CONNECTION_H
#define RECOVERY_WINDOWS_CONNECTION_H
#include "windows_hci.h"
#include "hci.h"
typedef struct {
    recovery_windows_hci *hci;
    recovery_hci_connection peer;
    uint8_t address[6], address_type;
    int completed, connected, disconnected;
    recovery_hci_event_callback event;
    void *event_context;
} recovery_windows_connection;
int recovery_windows_connect(recovery_windows_connection *connection, recovery_windows_hci *hci,
    const uint8_t address[6], uint8_t address_type, uint32_t timeout_ms);
int recovery_windows_disconnect(recovery_windows_connection *connection);
int recovery_windows_connection_poll(recovery_windows_connection *connection);
#endif
