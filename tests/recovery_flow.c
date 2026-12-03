#ifdef NDEBUG
#undef NDEBUG
#endif
#include "recovery.h"
#include "opack.h"
#include <assert.h>
#include <string.h>
typedef struct { recovery_buffer bytes; size_t offset; } wire;
static int write_bytes(void *context,void *data,size_t size){wire *w=context;return recovery_buffer_append(&w->bytes,data,size);}
static int read_bytes(void *context,void *data,size_t size){
    wire *w=context;if(size>w->bytes.size-w->offset)return -1;
    if(size)memcpy(data,w->bytes.data+w->offset,size);
    w->offset+=size;return 0;
}
static void prepare(wire *responses,recovery_stream *stream,recovery_session *server,int wrong_profile,int report){
    uint8_t key[64]={0};assert(!recovery_session_init(server,stream,key));
    uint8_t temporary[32];memcpy(temporary,server->keys.encrypt,32);
    memcpy(server->keys.encrypt,server->keys.decrypt,32);memcpy(server->keys.decrypt,temporary,32);
    recovery_buffer message={0};
    assert(!recovery_opack_dictionary(&message,3));
    assert(!recovery_opack_integer(&message,1));assert(!recovery_opack_integer(&message,3));
    assert(!recovery_opack_integer(&message,4));assert(!recovery_opack_integer(&message,100));
    assert(!recovery_opack_integer(&message,2));assert(!recovery_opack_dictionary(&message,5));
    assert(!recovery_opack_string(&message,"NeRDIntent"));assert(!recovery_opack_string(&message,"NeRDIntentRecoveryMenu"));
    assert(!recovery_opack_string(&message,"NeRDVersionKey"));assert(!recovery_opack_integer(&message,wrong_profile?3:2));
    assert(!recovery_opack_string(&message,"NeRDSupportsMessaging"));assert(!recovery_opack_bool(&message,1));
    assert(!recovery_opack_string(&message,"NeRDSupportsOOBMessaging"));assert(!recovery_opack_bool(&message,1));
    assert(!recovery_opack_string(&message,"NeRDSupportsEACS"));assert(!recovery_opack_bool(&message,0));
    assert(!recovery_session_send(server,message.data,message.size));recovery_buffer_free(&message);
    if(report){
        assert(!recovery_opack_dictionary(&message,3));
        assert(!recovery_opack_integer(&message,1));assert(!recovery_opack_integer(&message,1));
        assert(!recovery_opack_integer(&message,3));assert(!recovery_opack_string(&message,"osrEventID"));
        assert(!recovery_opack_integer(&message,2));assert(!recovery_opack_dictionary(&message,1));
        assert(!recovery_opack_string(&message,"NeRDState"));
        assert(!recovery_opack_string(&message,report==1?"NeRDStateEACSSuccess":"NeRDStateEACSFailed"));
        assert(!recovery_session_send(server,message.data,message.size));recovery_buffer_free(&message);
    }
    assert(responses->bytes.size);
}
typedef struct {wire *input,*output;} duplex;
static int client_read(void *context,void *data,size_t size){return read_bytes(((duplex *)context)->input,data,size);}
static int client_write(void *context,void *data,size_t size){return write_bytes(((duplex *)context)->output,data,size);}
static void run(int wrong_profile,int report,recovery_erase_result expected){
    wire responses={0},requests={0};duplex connection={&responses,&requests};
    recovery_stream peer={&responses,read_bytes,write_bytes},client={&connection,client_read,client_write};
    recovery_session server,session;prepare(&responses,&peer,&server,wrong_profile,report);
    uint8_t key[64]={0};assert(!recovery_session_init(&session,&client,key));char state[128];
    assert(recovery_erase(&session,100,state,sizeof(state))==expected);
    if(expected==RECOVERY_ERASE_REPORTED_SUCCESS)assert(!strcmp(state,"NeRDStateEACSSuccess"));
    /* Decode actual outgoing requests with the independently keyed peer session. */
    peer.context=&requests;server.stream=&peer;
    recovery_buffer message={0};assert(!recovery_session_receive(&server,&message));
    recovery_value *value=recovery_opack_decode(message.data,message.size);assert(value&&value->count==4);
    recovery_value_free(value);recovery_buffer_free(&message);
    if(!wrong_profile){
        assert(!recovery_session_receive(&server,&message));value=recovery_opack_decode(message.data,message.size);
        assert(value&&value->count==4);const recovery_value *command=recovery_dictionary_get(value->children[3],"NeRDCommand");
        assert(command&&command->size==15&&!memcmp(command->bytes,"NeRDCommandEACS",15));
        recovery_value_free(value);recovery_buffer_free(&message);
    }
    assert(requests.offset==requests.bytes.size);
    recovery_session_free(&session);recovery_session_free(&server);
    recovery_buffer_free(&responses.bytes);recovery_buffer_free(&requests.bytes);
}
int main(void){
    run(0,1,RECOVERY_ERASE_REPORTED_SUCCESS);
    run(0,2,RECOVERY_ERASE_REPORTED_FAILURE);
    run(0,0,RECOVERY_ERASE_UNKNOWN);
    run(1,0,RECOVERY_ERASE_NOT_SENT);
    return 0;
}
