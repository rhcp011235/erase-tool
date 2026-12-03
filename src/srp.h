#ifndef RECOVERY_SRP_H
#define RECOVERY_SRP_H
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint8_t private_value[40];
    uint8_t public_value[384];
    size_t public_size;
    uint8_t proof[64], expected_server_proof[64], shared_key[64];
    int initialized, proved;
} recovery_srp;
int recovery_srp_begin(recovery_srp *state);
/* Deterministic entry point for independent offline vectors; seed must be random in live use. */
int recovery_srp_begin_seed(recovery_srp *state, const uint8_t seed[32]);
int recovery_srp_challenge(recovery_srp *state, const void *salt, size_t salt_size,
    const void *server_public, size_t server_size, const char code[6]);
int recovery_srp_verify(recovery_srp *state, const void *proof, size_t size);
void recovery_srp_free(recovery_srp *state);
#endif
