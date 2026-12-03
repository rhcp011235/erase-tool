#include "pairing.h"
#include "opack_decode.h"
#include "srp.h"
#include "crypto.h"
#include <string.h>
static int tlv_byte(recovery_buffer *out, uint8_t tag, uint8_t value) {
    return recovery_tlv_append(out, tag, &value, 1);
}
static int response(recovery_stream *stream, uint8_t expected, recovery_buffer *out) {
    for (unsigned ignored = 0; ignored < 32; ++ignored) {
        uint8_t type;
        recovery_buffer frame = {0};
        if (recovery_frame_read(stream, &type, &frame)) return -1;
        if (type == 1 || type == 8) { recovery_buffer_free(&frame); continue; }
        recovery_value *value = type == 3 ? recovery_opack_decode(frame.data, frame.size) : NULL;
        const recovery_value *pd = recovery_dictionary_get(value, "_pd");
        int result = -1;
        if (value && !recovery_dictionary_get(value, "_ec") && !recovery_dictionary_get(value, "_em") &&
            pd && pd->type == OP_DATA && !recovery_buffer_append(out, pd->bytes, pd->size)) {
            recovery_buffer state = {0}, error = {0};
            int error_result = recovery_tlv_find(out->data, out->size, 7, &error);
            int state_result = recovery_tlv_find(out->data, out->size, 6, &state);
            if (error_result >= 0 && !error.size && state_result == 1 && state.size == 1 && state.data[0] == expected) result = 0;
            recovery_buffer_free(&state); recovery_buffer_free(&error);
        }
        recovery_value_free(value); recovery_buffer_free(&frame);
        if (result) recovery_buffer_free(out);
        return result;
    }
    return -1;
}
int recovery_pair(recovery_stream *stream, recovery_code_prompt prompt, void *context, uint8_t shared_key[64]) {
    if (!stream || !prompt || !shared_key) return -1;
    memset(shared_key, 0, 64);
    recovery_srp srp = {0};
    recovery_buffer outgoing = {0}, incoming = {0}, salt = {0}, server = {0}, proof = {0};
    char code[7] = {0};
    int result = -1;
    if (tlv_byte(&outgoing, 0, 0) || tlv_byte(&outgoing, 6, 1) || tlv_byte(&outgoing, 0x13, 0x10) ||
        recovery_pair_frame_write(stream, 2, outgoing.data, outgoing.size)) goto done;
    recovery_buffer_free(&outgoing);
    if (response(stream, 2, &incoming) || recovery_tlv_find(incoming.data, incoming.size, 2, &salt) != 1 ||
        recovery_tlv_find(incoming.data, incoming.size, 3, &server) != 1) goto done;
    recovery_buffer_free(&incoming);
    if (prompt(context, code) || code[6] || recovery_srp_begin(&srp) ||
        recovery_srp_challenge(&srp, salt.data, salt.size, server.data, server.size, code)) goto done;
    recovery_zero(code, sizeof(code));
    if (tlv_byte(&outgoing, 6, 3) || recovery_tlv_append(&outgoing, 3, srp.public_value, srp.public_size) ||
        recovery_tlv_append(&outgoing, 4, srp.proof, 64) ||
        recovery_pair_frame_write(stream, 3, outgoing.data, outgoing.size)) goto done;
    recovery_buffer_free(&outgoing);
    if (response(stream, 4, &incoming) || recovery_tlv_find(incoming.data, incoming.size, 4, &proof) != 1 ||
        recovery_srp_verify(&srp, proof.data, proof.size)) goto done;
    memcpy(shared_key, srp.shared_key, 64); result = 0;
done:
    recovery_zero(code, sizeof(code)); recovery_srp_free(&srp);
    if (outgoing.data) recovery_zero(outgoing.data, outgoing.capacity);
    recovery_buffer_free(&outgoing); recovery_buffer_free(&incoming);
    recovery_buffer_free(&salt); recovery_buffer_free(&server); recovery_buffer_free(&proof);
    return result;
}
