#ifndef RECOVERY_WINDOWS_STREAM_H
#define RECOVERY_WINDOWS_STREAM_H
#include "windows_channel.h"
#include "framing.h"
typedef struct {
    recovery_windows_channel *channel;
    recovery_sdu_receiver receiver;
    recovery_buffer incoming;
    uint32_t timeout_ms;
    uint16_t receive_credits;
    uint8_t identifier;
    int error;
} recovery_windows_stream;
int recovery_windows_stream_init(recovery_windows_stream *state, recovery_windows_channel *channel,
    uint32_t timeout_ms, recovery_stream *stream);
void recovery_windows_stream_free(recovery_windows_stream *state);
#endif
