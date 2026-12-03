#include "session.h"
#include "aead.h"
#include "crypto.h"
#include <stdlib.h>
#include <string.h>
static int advance(uint8_t nonce[12]) {
    for(unsigned i=0;i<12;++i) if(++nonce[i])return 0;
    return -1;
}
static int fail(recovery_session *session) {
    session->failed=1;recovery_session_keys_free(&session->keys);return -1;
}
int recovery_session_init(recovery_session *session,recovery_stream *stream,const uint8_t shared_key[64]) {
    if(!session||!stream||!stream->read_exact||!stream->write_exact||!shared_key)return -1;
    memset(session,0,sizeof(*session));session->stream=stream;
    if(recovery_session_keys_init(&session->keys,shared_key))return fail(session);
    return 0;
}
int recovery_session_send(recovery_session *session,const void *plain,size_t size) {
    if(!session||session->failed||!session->stream||(!plain&&size)||size>RECOVERY_FRAME_MAX-16)return -1;
    size_t length=size+16;
    uint8_t header[4]={5,(uint8_t)(length>>16),(uint8_t)(length>>8),(uint8_t)length};
    uint8_t *cipher=malloc(length);
    if(!cipher)return fail(session);
    int result=recovery_aead_encrypt(session->keys.encrypt,session->keys.send_nonce,header,4,plain,size,cipher,cipher+size);
    if(!result)result=session->stream->write_exact(session->stream->context,header,4);
    if(!result)result=session->stream->write_exact(session->stream->context,cipher,length);
    free(cipher);
    if(result||advance(session->keys.send_nonce))return fail(session);
    return 0;
}
int recovery_session_receive(recovery_session *session,recovery_buffer *plain) {
    if(!session||session->failed||!session->stream||!plain||plain->data||plain->size||plain->capacity||plain->error)return -1;
    for(unsigned ignored=0;ignored<32;++ignored) {
        uint8_t type;recovery_buffer frame={0};
        if(recovery_frame_read(session->stream,&type,&frame))return fail(session);
        if(type==1||type==8){recovery_buffer_free(&frame);continue;}
        if(type!=5||frame.size<16){recovery_buffer_free(&frame);return fail(session);}
        size_t size=frame.size-16;
        uint8_t header[4]={5,(uint8_t)(frame.size>>16),(uint8_t)(frame.size>>8),(uint8_t)frame.size};
        uint8_t *output=malloc(size?size:1);
        if(!output){recovery_buffer_free(&frame);return fail(session);}
        int result=recovery_aead_decrypt(session->keys.decrypt,session->keys.receive_nonce,header,4,frame.data,size,frame.data+size,output);
        recovery_buffer_free(&frame);
        if(result||advance(session->keys.receive_nonce)){
            recovery_zero(output,size);free(output);return fail(session);
        }
        plain->data=output;plain->size=size;plain->capacity=size?size:1;
        return 0;
    }
    return fail(session);
}
void recovery_session_free(recovery_session *session) {
    if(session)recovery_zero(session,sizeof(*session));
}
