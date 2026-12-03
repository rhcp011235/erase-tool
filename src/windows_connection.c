#include "windows_connection.h"
#include <string.h>
static void on_event(void *context, const uint8_t *event, size_t size) {
    recovery_windows_connection *connection = context;
    recovery_hci_connection peer;
    int result = recovery_hci_connection_complete(event, size, &peer);
    if (result == 1 && !connection->completed) {
        /* A failed attempt may not carry a valid peer address. */
        if (peer.status || (peer.role == 0 && peer.address_type == connection->address_type &&
                            !memcmp(peer.address, connection->address, 6))) {
            connection->peer = peer;
            connection->completed = 1;
            connection->connected = peer.status == 0;
        }
    }
    if (size == 6 && event[0] == 5 && event[1] == 4 && !event[2]) {
        uint16_t handle = (uint16_t)(event[3] | (uint16_t)event[4] << 8);
        if (connection->connected && handle == connection->peer.handle) {
            connection->connected = 0;
            connection->disconnected = 1;
        }
    }
    if (connection->event) connection->event(connection->event_context, event, size);
}
int recovery_windows_connect(recovery_windows_connection *connection, recovery_windows_hci *hci,
    const uint8_t address[6], uint8_t address_type, uint32_t timeout_ms) {
    uint8_t parameters[25];
    if (!connection || !hci || !hci->usb || !timeout_ms ||
        recovery_hci_create_connection(address, address_type, parameters)) {
        SetLastError(ERROR_INVALID_PARAMETER); return -1;
    }
    memset(connection, 0, sizeof(*connection));
    connection->hci = hci;
    memcpy(connection->address, address, 6);
    connection->address_type = address_type;
    uint8_t status;
    if (recovery_windows_hci_command(hci, 0x200d, parameters, sizeof(parameters), 3000,
            &status, on_event, connection)) return -1;
    if (status) { connection->peer.status = status; SetLastError(ERROR_CONNECTION_REFUSED); return -1; }
    DWORD wait_error = ERROR_TIMEOUT;
    ULONGLONG start = GetTickCount64();
    while (!connection->completed && GetTickCount64() - start < timeout_ms) {
        if (recovery_windows_hci_poll(hci, on_event, connection)) { wait_error = GetLastError(); break; }
    }
    if (!connection->completed) {
        recovery_windows_hci_command(hci, 0x200e, NULL, 0, 3000, &status, on_event, connection);
        /* Process a successful connection racing with the cancellation. */
        if (connection->connected) recovery_windows_disconnect(connection);
        SetLastError(wait_error);
        return -1;
    }
    if (!connection->connected) { SetLastError(ERROR_CONNECTION_REFUSED); return -1; }
    return 0;
}
int recovery_windows_connection_poll(recovery_windows_connection *connection) {
    if (!connection || !connection->hci) { SetLastError(ERROR_INVALID_PARAMETER); return -1; }
    return recovery_windows_hci_poll(connection->hci, on_event, connection);
}
int recovery_windows_disconnect(recovery_windows_connection *connection) {
    if (!connection || !connection->hci) { SetLastError(ERROR_INVALID_PARAMETER); return -1; }
    if (!connection->connected) return 0;
    uint8_t parameters[] = {(uint8_t)connection->peer.handle,
                           (uint8_t)(connection->peer.handle >> 8), 0x13};
    uint8_t status;
    if (recovery_windows_hci_command(connection->hci, 0x0406, parameters, sizeof(parameters),
        3000, &status, on_event, connection)) return -1;
    if (status) { SetLastError(ERROR_CONNECTION_ABORTED); return -1; }
    ULONGLONG start = GetTickCount64();
    while (connection->connected && GetTickCount64() - start < 3000) {
        if (recovery_windows_connection_poll(connection)) return -1;
    }
    if (connection->connected) { SetLastError(ERROR_TIMEOUT); return -1; }
    return 0;
}
