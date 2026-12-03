#include "recovery.h"
#include "opack.h"
#include <string.h>
#include <stdio.h>
static const recovery_value *key_integer(const recovery_value *value, int64_t key) {
    if(!value||value->type!=OP_DICTIONARY)return NULL;
    for(size_t i=0;i<value->count;++i){
        const recovery_value *k=value->children[2*i];
        if(k->type==OP_INTEGER&&k->integer==key)return value->children[2*i+1];
    }
    return NULL;
}
static int string_equal(const recovery_value *value,const char *text) {
    return value&&value->type==OP_STRING&&value->size==strlen(text)&&!memcmp(value->bytes,text,value->size);
}
int recovery_basicconfig_encode(recovery_buffer *out,uint32_t transaction) {
    return recovery_opack_dictionary(out,4)||
        recovery_opack_integer(out,1)||recovery_opack_integer(out,2)||
        recovery_opack_integer(out,2)||recovery_opack_dictionary(out,3)||
        recovery_opack_string(out,"NeRDVersionKey")||recovery_opack_integer(out,2)||
        recovery_opack_string(out,"NeRDSupportsMessaging")||recovery_opack_bool(out,1)||
        recovery_opack_string(out,"NeRDSupportsOOBMessaging")||recovery_opack_bool(out,1)||
        recovery_opack_integer(out,3)||recovery_opack_string(out,"_bsCf")||
        recovery_opack_integer(out,4)||recovery_opack_integer(out,transaction)?-1:0;
}
/* Prints every string-keyed entry of a dictionary, not just the ones the
   caller happens to look up -- so a field no known client checks (an
   unexpected device-reported flag, say) is still visible instead of
   silently discarded. */
static void dump_dictionary(const recovery_value *body, char *out, size_t capacity) {
    size_t used = 0; out[0] = 0;
    if (!body || body->type != OP_DICTIONARY) return;
    for (size_t i = 0; i < body->count; ++i) {
        const recovery_value *key = body->children[2*i], *value = body->children[2*i+1];
        if (!key || key->type != OP_STRING) continue;
        /* Large enough that no case below can truncate: a string entry is at
           most name(95) + ="" (3) + value(95) + NUL. */
        char entry[256];
        char name[96]; size_t name_len = key->size < sizeof(name)-1 ? key->size : sizeof(name)-1;
        memcpy(name, key->bytes, name_len); name[name_len] = 0;
        if (!value) snprintf(entry, sizeof(entry), "%s=<null>", name);
        else switch (value->type) {
            case OP_BOOL: snprintf(entry, sizeof(entry), "%s=%s", name, value->integer ? "true" : "false"); break;
            case OP_INTEGER: snprintf(entry, sizeof(entry), "%s=%lld", name, (long long)value->integer); break;
            case OP_STRING: {
                char text[96]; size_t text_len = value->size < sizeof(text)-1 ? value->size : sizeof(text)-1;
                memcpy(text, value->bytes, text_len); text[text_len] = 0;
                snprintf(entry, sizeof(entry), "%s=\"%s\"", name, text);
                break;
            }
            case OP_NULL: snprintf(entry, sizeof(entry), "%s=null", name); break;
            /* %lu + cast, not %zu: the MSVCRT runtime that Ubuntu's mingw-w64
               targets rejects the C99 z length modifier. Counts here are small. */
            default: snprintf(entry, sizeof(entry), "%s=<%s, %lu bytes/items>", name,
                value->type == OP_DATA ? "data" : value->type == OP_ARRAY ? "array" : "dict",
                (unsigned long)(value->size ? value->size : value->count));
        }
        size_t entry_len = strlen(entry);
        if (used + entry_len + 2 >= capacity) break;
        if (used) { out[used++] = ','; out[used++] = ' '; }
        memcpy(out + used, entry, entry_len); used += entry_len; out[used] = 0;
    }
}
int recovery_basicconfig_decode(const recovery_value *message,uint32_t transaction,recovery_profile *profile) {
    if(!profile||!message||message->type!=OP_DICTIONARY)return -1;
    const recovery_value *type=key_integer(message,1),*id=key_integer(message,4);
    if(!type||type->type!=OP_INTEGER||type->integer!=3||!id||id->type!=OP_INTEGER||id->integer!=transaction)return 0;
    const recovery_value *body=key_integer(message,2);
    dump_dictionary(body, profile->raw, sizeof(profile->raw));
    const recovery_value *intent=recovery_dictionary_get(body,"NeRDIntent");
    const recovery_value *version=recovery_dictionary_get(body,"NeRDVersionKey");
    const recovery_value *messaging=recovery_dictionary_get(body,"NeRDSupportsMessaging");
    const recovery_value *oob=recovery_dictionary_get(body,"NeRDSupportsOOBMessaging");
    const recovery_value *eacs=recovery_dictionary_get(body,"NeRDSupportsEACS");
    if(!intent||intent->type!=OP_STRING||!version||version->type!=OP_INTEGER||
       version->integer<0||version->integer>65535||!messaging||messaging->type!=OP_BOOL||
       !oob||oob->type!=OP_BOOL||!eacs||eacs->type!=OP_BOOL)return -1;
    profile->version=(int)version->integer;profile->messaging=(int)messaging->integer;
    profile->oob=(int)oob->integer;profile->eacs=(int)eacs->integer;
    profile->recovery_menu=string_equal(intent,"NeRDIntentRecoveryMenu");
    return 1;
}
int recovery_basicconfig(recovery_session *session,uint32_t transaction,recovery_profile *profile) {
    recovery_buffer request={0};
    int result=recovery_basicconfig_encode(&request,transaction);
    if(!result)result=recovery_session_send(session,request.data,request.size);
    recovery_buffer_free(&request);
    if(result)return -1;
    for(unsigned i=0;i<64;++i){
        recovery_buffer response={0};
        if(recovery_session_receive(session,&response))return -1;
        recovery_value *value=recovery_opack_decode(response.data,response.size);
        result=recovery_basicconfig_decode(value,transaction,profile);
        recovery_value_free(value);recovery_buffer_free(&response);
        if(result)return result==1?0:-1;
    }
    return -1;
}
int recovery_eacs_encode(recovery_buffer *out,uint32_t transaction) {
    return recovery_opack_dictionary(out,4)||
        recovery_opack_integer(out,1)||recovery_opack_integer(out,1)||
        recovery_opack_integer(out,2)||recovery_opack_dictionary(out,1)||
        recovery_opack_string(out,"NeRDCommand")||recovery_opack_string(out,"NeRDCommandEACS")||
        recovery_opack_integer(out,3)||recovery_opack_string(out,"osrEventID")||
        recovery_opack_integer(out,4)||recovery_opack_integer(out,transaction)?-1:0;
}
int recovery_profile_matches(const recovery_profile *profile) {
    return profile&&profile->version==2&&profile->recovery_menu&&profile->messaging==1&&
        profile->oob==1&&profile->eacs==0;
}
recovery_erase_result recovery_erase(recovery_session *session,uint32_t transaction,
    char *reported_state,size_t state_capacity) {
    if(!session||!reported_state||!state_capacity||transaction==UINT32_MAX)return RECOVERY_ERASE_NOT_SENT;
    reported_state[0]=0;
    recovery_profile profile;
    if(recovery_basicconfig(session,transaction,&profile)||!recovery_profile_matches(&profile))return RECOVERY_ERASE_NOT_SENT;
    recovery_buffer request={0};
    if(recovery_eacs_encode(&request,transaction+1)){recovery_buffer_free(&request);return RECOVERY_ERASE_NOT_SENT;}
    /* Any write failure may occur after the peer received some or all of the command. */
    int result=recovery_session_send(session,request.data,request.size);
    recovery_buffer_free(&request);
    if(result)return RECOVERY_ERASE_UNKNOWN;
    for(unsigned i=0;i<64;++i){
        recovery_buffer response={0};
        if(recovery_session_receive(session,&response))return RECOVERY_ERASE_UNKNOWN;
        recovery_value *value=recovery_opack_decode(response.data,response.size);
        const recovery_value *type=key_integer(value,1),*event=key_integer(value,3),*body=key_integer(value,2);
        const recovery_value *state=recovery_dictionary_get(body,"NeRDState");
        if(type&&type->type==OP_INTEGER&&type->integer==1&&string_equal(event,"osrEventID")&&state&&state->type==OP_STRING){
            size_t count=state->size;
            if(count>=state_capacity)count=state_capacity-1;
            for (size_t i = 0; i < count; ++i) {
                uint8_t byte = state->bytes[i];
                reported_state[i] = byte >= 0x20 && byte <= 0x7e ? (char)byte : '?';
            }
            reported_state[count] = '\0';
            int success=string_equal(state,"NeRDStateEACSSuccess");
            recovery_value_free(value);recovery_buffer_free(&response);
            return success?RECOVERY_ERASE_REPORTED_SUCCESS:RECOVERY_ERASE_REPORTED_FAILURE;
        }
        int malformed=!value;
        recovery_value_free(value);recovery_buffer_free(&response);
        if(malformed)return RECOVERY_ERASE_UNKNOWN;
    }
    return RECOVERY_ERASE_UNKNOWN;
}
