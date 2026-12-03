#ifdef NDEBUG
#undef NDEBUG
#endif
#include "recovery.h"
#include "opack.h"
#include <assert.h>
#include <string.h>

/* Builds a BasicConfig-style response: top-level dict {1:type, 4:id, 2:body}.
   `extra` adds the device-reported flags no client gates on (NeRDSupportsErase,
   NeRDEraseEnabled), so the raw-dump path is exercised. `drop_eacs` omits a
   required field to force the malformed branch. */
static void build_response(recovery_buffer *out, int type, uint32_t id, int version,
                           int extra, int drop_eacs) {
    int required = drop_eacs ? 4 : 5;
    int body_count = required + (extra ? 2 : 0);
    assert(!recovery_opack_dictionary(out, 3));
    assert(!recovery_opack_integer(out, 1)); assert(!recovery_opack_integer(out, type));
    assert(!recovery_opack_integer(out, 4)); assert(!recovery_opack_integer(out, id));
    assert(!recovery_opack_integer(out, 2)); assert(!recovery_opack_dictionary(out, body_count));
    assert(!recovery_opack_string(out, "NeRDIntent"));
    assert(!recovery_opack_string(out, "NeRDIntentRecoveryMenu"));
    assert(!recovery_opack_string(out, "NeRDVersionKey")); assert(!recovery_opack_integer(out, version));
    assert(!recovery_opack_string(out, "NeRDSupportsMessaging")); assert(!recovery_opack_bool(out, 1));
    assert(!recovery_opack_string(out, "NeRDSupportsOOBMessaging")); assert(!recovery_opack_bool(out, 1));
    if (!drop_eacs) { assert(!recovery_opack_string(out, "NeRDSupportsEACS")); assert(!recovery_opack_bool(out, 0)); }
    if (extra) {
        assert(!recovery_opack_string(out, "NeRDSupportsErase")); assert(!recovery_opack_bool(out, 1));
        assert(!recovery_opack_string(out, "NeRDEraseEnabled")); assert(!recovery_opack_bool(out, 0));
    }
}

static int decode_response(recovery_buffer *buf, uint32_t transaction, recovery_profile *profile) {
    recovery_value *value = recovery_opack_decode(buf->data, buf->size);
    int result = recovery_basicconfig_decode(value, transaction, profile);
    recovery_value_free(value);
    return result;
}

int main(void) {
    /* Encoders round-trip through the decoder. */
    recovery_buffer encoded={0};
    assert(!recovery_basicconfig_encode(&encoded,123));
    recovery_value *value=recovery_opack_decode(encoded.data,encoded.size);
    assert(value&&value->type==OP_DICTIONARY&&value->count==4);
    recovery_value_free(value);recovery_buffer_free(&encoded);
    assert(!recovery_eacs_encode(&encoded,124));
    value=recovery_opack_decode(encoded.data,encoded.size);
    assert(value&&value->count==4);
    const recovery_value *body=value->children[3];
    const recovery_value *command=recovery_dictionary_get(body,"NeRDCommand");
    assert(command&&command->type==OP_STRING&&command->size==15&&!memcmp(command->bytes,"NeRDCommandEACS",15));
    recovery_value_free(value);recovery_buffer_free(&encoded);

    /* Profile gate. */
    recovery_profile profile={2,1,1,0,1,{0}};
    assert(recovery_profile_matches(&profile));
    profile.eacs=1;assert(!recovery_profile_matches(&profile));
    profile.eacs=0;profile.version=3;assert(!recovery_profile_matches(&profile));

    /* Decode: a matching response populates the gated fields and reports 1. */
    recovery_buffer response={0};
    build_response(&response, 3, 777, 2, 0, 0);
    recovery_profile decoded; memset(&decoded, 0xAB, sizeof(decoded));
    assert(decode_response(&response, 777, &decoded) == 1);
    assert(decoded.version==2 && decoded.messaging==1 && decoded.oob==1 && decoded.eacs==0);
    assert(decoded.recovery_menu==1);
    recovery_buffer_free(&response);

    /* Decode: extra device-reported flags survive into the raw dump even though
       nothing gates on them -- the whole point of recovery_profile.raw. */
    recovery_buffer with_extra={0};
    build_response(&with_extra, 3, 778, 2, 1, 0);
    assert(decode_response(&with_extra, 778, &decoded) == 1);
    assert(strstr(decoded.raw, "NeRDSupportsEACS=false"));
    assert(strstr(decoded.raw, "NeRDSupportsErase=true"));
    assert(strstr(decoded.raw, "NeRDEraseEnabled=false"));
    assert(strstr(decoded.raw, "NeRDVersionKey=2"));
    assert(strstr(decoded.raw, "NeRDIntent=\"NeRDIntentRecoveryMenu\""));
    recovery_buffer_free(&with_extra);

    /* Decode: a response for a different transaction is not ours (0, not an error). */
    recovery_buffer other_txn={0};
    build_response(&other_txn, 3, 999, 2, 0, 0);
    assert(decode_response(&other_txn, 778, &decoded) == 0);
    recovery_buffer_free(&other_txn);

    /* Decode: a response of the wrong message type is likewise skipped. */
    recovery_buffer wrong_type={0};
    build_response(&wrong_type, 1, 778, 2, 0, 0);
    assert(decode_response(&wrong_type, 778, &decoded) == 0);
    recovery_buffer_free(&wrong_type);

    /* Decode: ours by id/type but missing a required field is malformed (-1). */
    recovery_buffer missing={0};
    build_response(&missing, 3, 778, 2, 0, 1);
    assert(decode_response(&missing, 778, &decoded) == -1);
    recovery_buffer_free(&missing);

    /* Decode: garbage bytes never crash and never claim a match. */
    uint8_t junk[] = {0xff, 0x00, 0x42, 0x13};
    recovery_value *bad = recovery_opack_decode(junk, sizeof(junk));
    assert(recovery_basicconfig_decode(bad, 1, &decoded) <= 0);
    recovery_value_free(bad);
    assert(recovery_basicconfig_decode(NULL, 1, &decoded) == -1);

    return 0;
}
