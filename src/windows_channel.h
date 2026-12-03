#ifndef RECOVERY_WINDOWS_CHANNEL_H
#define RECOVERY_WINDOWS_CHANNEL_H
#include "windows_connection.h"
#include "channel.h"
#include "l2cap.h"
#include "sdu.h"
typedef struct {
    recovery_windows_connection *connection;
    recovery_channel channel;
    recovery_acl_reassembler acl;
    uint8_t pending[131080];
    size_t used;
    uint16_t acl_mtu;
    int error;
    unsigned outstanding;
    recovery_hci_event_callback previous_event;
    void *previous_context;
    int event_installed;
    recovery_l2cap_receiver receive;
    void *receive_context;
} recovery_windows_channel;
int recovery_windows_channel_open(recovery_windows_channel *channel,
    recovery_windows_connection *connection, uint16_t acl_mtu, uint32_t timeout_ms);
int recovery_windows_channel_acl_write(recovery_windows_channel *channel, const void *packet, size_t size);
int recovery_windows_channel_poll(recovery_windows_channel *channel);
void recovery_windows_channel_free(recovery_windows_channel *channel);
#endif
