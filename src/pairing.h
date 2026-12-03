#ifndef RECOVERY_PAIRING_H
#define RECOVERY_PAIRING_H
#include "framing.h"
typedef int (*recovery_code_prompt)(void *context, char code[7]);
/* Returns a verified shared key only after M4. No recovery command is sent here. */
int recovery_pair(recovery_stream *stream, recovery_code_prompt prompt, void *context, uint8_t shared_key[64]);
#endif
