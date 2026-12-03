#ifndef RECOVERY_WINDOWS_USB_H
#define RECOVERY_WINDOWS_USB_H
#include <windows.h>
#include <stddef.h>
#include <stdint.h>
typedef struct recovery_usb recovery_usb;
recovery_usb *recovery_usb_open(const wchar_t *path);
recovery_usb *recovery_usb_discover(void);
void recovery_usb_close(recovery_usb *usb);
int recovery_usb_read(recovery_usb *usb, int events, void *data, size_t capacity, size_t *received);
int recovery_usb_acl_write(recovery_usb *usb, const void *data, size_t size);
int recovery_usb_command(recovery_usb *usb, const void *data, size_t size);
#endif
