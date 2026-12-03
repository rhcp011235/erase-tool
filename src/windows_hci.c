#include "windows_hci.h"
#include "hci.h"
#include <string.h>
static int fill(recovery_windows_hci *hci) {
    size_t received = 0;
    if (hci->used == sizeof(hci->pending)) { SetLastError(ERROR_INVALID_DATA); return -1; }
    if (recovery_usb_read(hci->usb, 1, hci->pending + hci->used,
                         sizeof(hci->pending) - hci->used, &received)) {
        return GetLastError() == ERROR_SEM_TIMEOUT ? 0 : -1;
    }
    hci->used += received;
    return 0;
}
static void consume(recovery_windows_hci *hci, size_t length) {
    memmove(hci->pending, hci->pending + length, hci->used - length);
    hci->used -= length;
}
static size_t available(recovery_windows_hci *hci) {
    if (hci->used < 2) return 0;
    size_t length = (size_t)hci->pending[1] + 2;
    return length <= hci->used ? length : 0;
}
int recovery_windows_hci_poll(recovery_windows_hci *hci, recovery_hci_event_callback callback, void *context) {
    if (!hci || !hci->usb) { SetLastError(ERROR_INVALID_PARAMETER); return -1; }
    if (!available(hci) && fill(hci)) return -1;
    size_t length;
    while ((length = available(hci))) {
        if (callback) callback(context, hci->pending, length);
        consume(hci, length);
    }
    return 0;
}
int recovery_windows_hci_command(recovery_windows_hci *hci, uint16_t opcode, const void *parameters,
    size_t size, uint32_t timeout_ms, uint8_t *controller_status,
    recovery_hci_event_callback callback, void *context) {
    uint8_t packet[258]; size_t packet_size;
    if (!hci || !hci->usb || !controller_status || recovery_hci_encode(opcode, parameters, size, packet, &packet_size)) {
        SetLastError(ERROR_INVALID_PARAMETER); return -1;
    }
    /* Dispatch complete queued events before submitting another command. */
    size_t length;
    while ((length = available(hci))) {
        if (callback) callback(context, hci->pending, length);
        consume(hci, length);
    }
    if (recovery_usb_command(hci->usb, packet, packet_size)) return -1;
    ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < timeout_ms) {
        if (!available(hci) && fill(hci)) return -1;
        while ((length = available(hci))) {
            const uint8_t *data; size_t data_size;
            int result = recovery_hci_response(hci->pending, length, opcode, controller_status, &data, &data_size);
            if (result < 0) { SetLastError(ERROR_INVALID_DATA); return -1; }
            if (!result && callback) callback(context, hci->pending, length);
            consume(hci, length);
            if (result == 1) return 0;
        }
    }
    SetLastError(ERROR_TIMEOUT); return -1;
}
