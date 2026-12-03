#ifndef RECOVERY_SESSION_H
#define RECOVERY_SESSION_H
#include "framing.h"
#include "session_keys.h"
typedef struct { recovery_stream *stream; recovery_session_keys keys; int failed; } recovery_session;
int recovery_session_init(recovery_session *session, recovery_stream *stream, const uint8_t shared_key[64]);
int recovery_session_send(recovery_session *session, const void *plain, size_t size);
int recovery_session_receive(recovery_session *session, recovery_buffer *plain);
void recovery_session_free(recovery_session *session);
#endif
