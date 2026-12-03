#ifndef RECOVERY_MESSAGES_H
#define RECOVERY_MESSAGES_H
#include "session.h"
#include "opack_decode.h"
typedef struct {
    int version, messaging, oob, eacs, recovery_menu;
    /* Every key/value pair actually present in the device's BasicConfig body,
       not just the ones the gate checks -- e.g. a device may also report
       NeRDSupportsErase, NeRDEraseEnabled, NeRDRecoveryDisabled,
       NeRDSupportsSlowRoll. None of those are known to be checked by the
       decompiled Hertz binary, src/recovery.c's own gate, or the iSkorpion
       Android app, so print them rather than silently discard them. */
    char raw[1024];
} recovery_profile;
int recovery_basicconfig_encode(recovery_buffer *out, uint32_t transaction);
/* 1 matching response, 0 unrelated, -1 malformed/incomplete profile. */
int recovery_basicconfig_decode(const recovery_value *message, uint32_t transaction, recovery_profile *profile);
int recovery_basicconfig(recovery_session *session, uint32_t transaction, recovery_profile *profile);
typedef enum {
    RECOVERY_ERASE_NOT_SENT = -1,
    RECOVERY_ERASE_UNKNOWN = -2,
    RECOVERY_ERASE_REPORTED_FAILURE = -3,
    RECOVERY_ERASE_REPORTED_SUCCESS = 0
} recovery_erase_result;
int recovery_eacs_encode(recovery_buffer *out, uint32_t transaction);
/* Exact profile gate found in the supplied executable. */
int recovery_profile_matches(const recovery_profile *profile);
recovery_erase_result recovery_erase(recovery_session *session, uint32_t transaction,
    char *reported_state, size_t state_capacity);
#endif
