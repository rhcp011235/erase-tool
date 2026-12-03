#ifdef NDEBUG
#undef NDEBUG
#endif
#include "recovery.h"
#include <assert.h>
#include <string.h>
int main(void) {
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
    recovery_profile profile={2,1,1,0,1};
    assert(recovery_profile_matches(&profile));
    profile.eacs=1;assert(!recovery_profile_matches(&profile));
    profile.eacs=0;profile.version=3;assert(!recovery_profile_matches(&profile));
    return 0;
}
