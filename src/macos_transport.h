#ifndef RECOVERY_MACOS_TRANSPORT_H
#define RECOVERY_MACOS_TRANSPORT_H
#include "framing.h"
typedef struct recovery_mac_transport recovery_mac_transport;
recovery_mac_transport *recovery_mac_open(const char *uuid, double timeout_seconds, recovery_stream *stream);
void recovery_mac_close(recovery_mac_transport *transport);
#endif
