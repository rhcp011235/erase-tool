#include "windows_channel.h"
#include <string.h>
static void controller_event(void *context,const uint8_t *event,size_t size) {
    recovery_windows_channel *channel=context;
    if(size>=3&&event[0]==0x13){
        unsigned handles=event[2];
        if(size!=3+(size_t)handles*4){channel->error=1;return;}
        for(unsigned i=0;i<handles;++i){
            const uint8_t *p=event+3+4*i;
            uint16_t handle=(uint16_t)(p[0]|(uint16_t)p[1]<<8);
            unsigned count=(unsigned)p[2]|(unsigned)p[3]<<8;
            if(handle==channel->connection->peer.handle){
                if(count>channel->outstanding)channel->error=1;
                else channel->outstanding-=count;
            }
        }
    }
    if(channel->previous_event)channel->previous_event(channel->previous_context,event,size);
}
int recovery_windows_channel_acl_write(recovery_windows_channel *channel,const void *packet,size_t size) {
    if(!channel||!channel->connection||!channel->event_installed)return -1;
    ULONGLONG start=GetTickCount64();
    while(channel->outstanding){
        if(channel->error||!channel->connection->connected||
           recovery_windows_connection_poll(channel->connection))return -1;
        if(GetTickCount64()-start>=10000){SetLastError(ERROR_TIMEOUT);return -1;}
    }
    if(channel->error||!channel->connection->connected)return -1;
    if(recovery_usb_acl_write(channel->connection->hci->usb,packet,size))return -1;
    ++channel->outstanding;
    return 0;
}
static int send_acl(void *context,const void *packet,size_t size) {
    return recovery_windows_channel_acl_write(context,packet,size);
}
static void receive_pdu(void *context, uint16_t cid, const uint8_t *payload, size_t size) {
    recovery_windows_channel *channel = context;
    if (cid == 5) {
        if (recovery_channel_signal(&channel->channel, payload, size) < 0) { channel->error = 1; return; }
        /* Acknowledge signaling requests, including disconnect, as in the original receive loop. */
        size_t offset = 0;
        while (size - offset >= 4) {
            const uint8_t *p = payload + offset;
            size_t length = (size_t)p[2] | (size_t)p[3] << 8;
            if (length > size - offset - 4) { channel->error = 1; return; }
            uint8_t reply[8] = {0}; size_t reply_size = 0;
            if (p[0] == 6 && length == 4) {
                uint16_t destination = (uint16_t)(p[4] | (uint16_t)p[5] << 8);
                uint16_t source = (uint16_t)(p[6] | (uint16_t)p[7] << 8);
                if (destination == channel->channel.local_cid && source == channel->channel.remote_cid) {
                    memcpy(reply, p, 8); reply[0] = 7; reply_size = 8;
                }
            } else if (p[0] == 0x12) {
                reply[0] = 0x13; reply[1] = p[1]; reply[2] = 2;
                reply_size = 6;
            }
            if (reply_size && recovery_l2cap_send(channel->connection->peer.handle,5,channel->acl_mtu,
                    reply,reply_size,send_acl,channel)) channel->error = 1;
            offset += length + 4;
        }
    } else if (cid == channel->channel.local_cid && channel->receive) {
        channel->receive(channel->receive_context, cid, payload, size);
    }
}
void recovery_windows_channel_free(recovery_windows_channel *channel) {
    if (!channel) return;
    if(channel->event_installed&&channel->connection&&channel->connection->event_context==channel){
        channel->connection->event=channel->previous_event;
        channel->connection->event_context=channel->previous_context;
    }
    channel->event_installed=0;
    recovery_acl_reassembler_free(&channel->acl);
    channel->channel.open = 0;
    channel->used = 0;
}
int recovery_windows_channel_poll(recovery_windows_channel *channel) {
    if (!channel || !channel->connection || !channel->connection->connected || channel->error) {
        SetLastError(ERROR_CONNECTION_ABORTED); return -1;
    }
    if (recovery_windows_connection_poll(channel->connection)) return -1;
    if (!channel->connection->connected) { SetLastError(ERROR_CONNECTION_ABORTED); return -1; }
    size_t received = 0;
    if (channel->used == sizeof(channel->pending)) { SetLastError(ERROR_INVALID_DATA); return -1; }
    if (recovery_usb_read(channel->connection->hci->usb, 0, channel->pending + channel->used,
                         sizeof(channel->pending) - channel->used, &received)) {
        if (GetLastError() == ERROR_SEM_TIMEOUT) return 0;
        return -1;
    }
    channel->used += received;
    size_t offset = 0;
    while (channel->used - offset >= 4) {
        const uint8_t *p = channel->pending + offset;
        size_t size = ((size_t)p[2] | (size_t)p[3] << 8) + 4;
        if (size > channel->used - offset) break;
        if (recovery_acl_receive(&channel->acl, p, size, receive_pdu, channel) < 0 || channel->error) {
            SetLastError(ERROR_INVALID_DATA); return -1;
        }
        offset += size;
    }
    if (offset) {
        memmove(channel->pending, channel->pending + offset, channel->used - offset);
        channel->used -= offset;
    }
    return 0;
}
int recovery_windows_channel_open(recovery_windows_channel *channel,
    recovery_windows_connection *connection, uint16_t acl_mtu, uint32_t timeout_ms) {
    if (!channel || !connection || !connection->connected || acl_mtu < 27 || !timeout_ms) {
        SetLastError(ERROR_INVALID_PARAMETER); return -1;
    }
    memset(channel, 0, sizeof(*channel));
    channel->connection = connection; channel->acl_mtu = acl_mtu;
    channel->acl.handle = connection->peer.handle;
    channel->previous_event=connection->event;channel->previous_context=connection->event_context;
    connection->event=controller_event;connection->event_context=channel;channel->event_installed=1;
    recovery_channel_begin(&channel->channel, 1, 0x40);
    uint8_t request[14];
    if (recovery_l2cap_connect_request(1, 0x82, 0x40, 2048, 247, 32, request) ||
        recovery_l2cap_send(connection->peer.handle, 5, acl_mtu, request, sizeof(request), send_acl, channel)) goto fail;
    ULONGLONG start = GetTickCount64();
    while (channel->channel.waiting && GetTickCount64() - start < timeout_ms) {
        if (recovery_windows_channel_poll(channel)) goto fail;
    }
    if (channel->channel.waiting) { SetLastError(ERROR_TIMEOUT); goto fail; }
    if (!channel->channel.open) { SetLastError(ERROR_CONNECTION_REFUSED); goto fail; }
    return 0;
fail: {
    DWORD error = GetLastError(); recovery_windows_channel_free(channel); SetLastError(error); return -1;
}}
