#include "windows_usb.h"
#include <winusb.h>
#include <usb.h>
#include <stdlib.h>
#include <limits.h>
struct recovery_usb {
    HANDLE file;
    WINUSB_INTERFACE_HANDLE usb_handle;
    UCHAR events, acl_in, acl_out;
};
void recovery_usb_close(recovery_usb *usb) {
    if (!usb) return;
    if (usb->usb_handle) WinUsb_Free(usb->usb_handle);
    if (usb->file != INVALID_HANDLE_VALUE) CloseHandle(usb->file);
    free(usb);
}
recovery_usb *recovery_usb_open(const wchar_t *path) {
    if (!path) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }
    recovery_usb *usb = calloc(1, sizeof(*usb));
    if (!usb) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    usb->file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    if (usb->file == INVALID_HANDLE_VALUE) goto fail;
    if (!WinUsb_Initialize(usb->file, &usb->usb_handle)) goto fail;
    USB_INTERFACE_DESCRIPTOR descriptor;
    if (!WinUsb_QueryInterfaceSettings(usb->usb_handle, 0, &descriptor)) goto fail;
    if ((descriptor.bInterfaceClass != 0xe0 && descriptor.bInterfaceClass != 0xff) ||
        descriptor.bInterfaceSubClass != 1 || descriptor.bInterfaceProtocol != 1) {
        SetLastError(ERROR_NOT_SUPPORTED); goto fail;
    }
    for (UCHAR i = 0; i < descriptor.bNumEndpoints; ++i) {
        WINUSB_PIPE_INFORMATION pipe;
        if (!WinUsb_QueryPipe(usb->usb_handle, 0, i, &pipe)) goto fail;
        if (pipe.PipeType == UsbdPipeTypeInterrupt && (pipe.PipeId & 0x80)) usb->events = pipe.PipeId;
        else if (pipe.PipeType == UsbdPipeTypeBulk) {
            if (pipe.PipeId & 0x80) usb->acl_in = pipe.PipeId;
            else usb->acl_out = pipe.PipeId;
        }
    }
    if (!usb->events || !usb->acl_in || !usb->acl_out) { SetLastError(ERROR_NOT_SUPPORTED); goto fail; }
    ULONG timeout = 150;
    if (!WinUsb_SetPipePolicy(usb->usb_handle, usb->events, PIPE_TRANSFER_TIMEOUT, sizeof(timeout), &timeout) ||
        !WinUsb_SetPipePolicy(usb->usb_handle, usb->acl_in, PIPE_TRANSFER_TIMEOUT, sizeof(timeout), &timeout)) goto fail;
    timeout = 3000;
    if (!WinUsb_SetPipePolicy(usb->usb_handle, usb->acl_out, PIPE_TRANSFER_TIMEOUT, sizeof(timeout), &timeout)) goto fail;
    return usb;
fail: {
    DWORD error = GetLastError(); recovery_usb_close(usb); SetLastError(error); return NULL;
}}
int recovery_usb_read(recovery_usb *usb, int events, void *data, size_t capacity, size_t *received) {
    if (!usb || !data || !received || capacity > ULONG_MAX) { SetLastError(ERROR_INVALID_PARAMETER); return -1; }
    ULONG length = 0;
    BOOL ok = WinUsb_ReadPipe(usb->usb_handle, events ? usb->events : usb->acl_in, data, (ULONG)capacity, &length, NULL);
    *received = length;
    return ok ? 0 : -1;
}
int recovery_usb_acl_write(recovery_usb *usb, const void *data, size_t size) {
    if (!usb || (!data && size) || size > ULONG_MAX) { SetLastError(ERROR_INVALID_PARAMETER); return -1; }
    ULONG written = 0;
    if (!WinUsb_WritePipe(usb->usb_handle, usb->acl_out, (PUCHAR)data, (ULONG)size, &written, NULL)) return -1;
    if (written != size) { SetLastError(ERROR_WRITE_FAULT); return -1; }
    return 0;
}
int recovery_usb_command(recovery_usb *usb, const void *data, size_t size) {
    if (!usb || (!data && size) || size > UINT16_MAX) { SetLastError(ERROR_INVALID_PARAMETER); return -1; }
    WINUSB_SETUP_PACKET setup = {0};
    setup.RequestType = 0x20;
    setup.Length = (USHORT)size;
    ULONG written = 0;
    if (!WinUsb_ControlTransfer(usb->usb_handle, setup, (PUCHAR)data, (ULONG)size, &written, NULL)) return -1;
    if (written != size) { SetLastError(ERROR_WRITE_FAULT); return -1; }
    return 0;
}

/* Resolve driver-provided interface GUIDs rather than assuming a vendor GUID. */
#include <setupapi.h>
#include <objbase.h>
#include <wchar.h>
static recovery_usb *open_guid(const GUID *guid) {
    HDEVINFO set = SetupDiGetClassDevsW(guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (set == INVALID_HANDLE_VALUE) return NULL;
    recovery_usb *usb = NULL;
    SP_DEVICE_INTERFACE_DATA item = {0};
    item.cbSize = sizeof(item);
    for (DWORD index = 0; SetupDiEnumDeviceInterfaces(set, NULL, guid, index, &item); ++index) {
        DWORD needed = 0;
        SetupDiGetDeviceInterfaceDetailW(set, &item, NULL, 0, &needed, NULL);
        if (needed < sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W)) continue;
        PSP_DEVICE_INTERFACE_DETAIL_DATA_W detail = calloc(1, needed);
        if (!detail) break;
        detail->cbSize = sizeof(*detail);
        if (SetupDiGetDeviceInterfaceDetailW(set, &item, detail, needed, NULL, NULL))
            usb = recovery_usb_open(detail->DevicePath);
        free(detail);
        if (usb) break;
    }
    SetupDiDestroyDeviceInfoList(set);
    return usb;
}
recovery_usb *recovery_usb_discover(void) {
    HDEVINFO set = SetupDiGetClassDevsW(NULL, L"USB", NULL, DIGCF_PRESENT | DIGCF_ALLCLASSES);
    if (set == INVALID_HANDLE_VALUE) return NULL;
    SP_DEVINFO_DATA device = {0};
    device.cbSize = sizeof(device);
    recovery_usb *usb = NULL;
    for (DWORD index = 0; SetupDiEnumDeviceInfo(set, index, &device); ++index) {
        wchar_t service[64] = {0};
        if (!SetupDiGetDeviceRegistryPropertyW(set, &device, SPDRP_SERVICE, NULL,
                (PBYTE)service, sizeof(service) - sizeof(wchar_t), NULL) || _wcsicmp(service, L"WinUSB")) continue;
        HKEY key = SetupDiOpenDevRegKey(set, &device, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_QUERY_VALUE);
        if (key == INVALID_HANDLE_VALUE) continue;
        wchar_t guids[1026] = {0};
        DWORD type = 0, size = sizeof(guids) - 2 * sizeof(wchar_t);
        LSTATUS result = RegQueryValueExW(key, L"DeviceInterfaceGUIDs", NULL, &type, (BYTE *)guids, &size);
        if (result != ERROR_SUCCESS) {
            size = sizeof(guids) - 2 * sizeof(wchar_t);
            result = RegQueryValueExW(key, L"DeviceInterfaceGUID", NULL, &type, (BYTE *)guids, &size);
        }
        RegCloseKey(key);
        if (result != ERROR_SUCCESS || (type != REG_SZ && type != REG_MULTI_SZ) || size % sizeof(wchar_t)) continue;
        for (wchar_t *text = guids; *text; text += wcslen(text) + 1) {
            GUID guid;
            if (SUCCEEDED(CLSIDFromString(text, &guid))) usb = open_guid(&guid);
            if (usb || type == REG_SZ) break;
        }
        if (usb) break;
    }
    SetupDiDestroyDeviceInfoList(set);
    if (!usb) SetLastError(ERROR_NOT_FOUND);
    return usb;
}
