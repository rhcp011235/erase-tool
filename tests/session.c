#ifdef NDEBUG
#undef NDEBUG
#endif
#include "session.h"
#include <assert.h>
#include <string.h>
typedef struct { recovery_buffer bytes; size_t offset; } wire;
static int write_bytes(void *context, void *data, size_t size) {
    wire *w=context; return recovery_buffer_append(&w->bytes,data,size);
}
static int read_bytes(void *context, void *data, size_t size) {
    wire *w=context;
    if(size>w->bytes.size-w->offset)return -1;
    if(size)memcpy(data,w->bytes.data+w->offset,size);
    w->offset+=size;return 0;
}
static void peer_init(recovery_session *s,recovery_stream *stream,const uint8_t key[64]) {
    assert(!recovery_session_init(s,stream,key));
    uint8_t tmp[32];memcpy(tmp,s->keys.encrypt,32);
    memcpy(s->keys.encrypt,s->keys.decrypt,32);memcpy(s->keys.decrypt,tmp,32);
}
int main(void) {
    uint8_t key[64]={0}; wire w={0};
    recovery_stream stream={&w,read_bytes,write_bytes};
    recovery_session sender,receiver;
    assert(!recovery_session_init(&sender,&stream,key));peer_init(&receiver,&stream,key);
    assert(!recovery_session_send(&sender,"hello",5));
    size_t first=w.bytes.size;
    assert(!recovery_session_send(&sender,"world",5));
    assert(memcmp(w.bytes.data+4,w.bytes.data+first+4,21));
    recovery_buffer plain={0};
    assert(!recovery_session_receive(&receiver,&plain));
    assert(plain.size==5&&!memcmp(plain.data,"hello",5));recovery_buffer_free(&plain);
    assert(!recovery_session_receive(&receiver,&plain));
    assert(plain.size==5&&!memcmp(plain.data,"world",5));recovery_buffer_free(&plain);
    assert(sender.keys.send_nonce[0]==2&&receiver.keys.receive_nonce[0]==2);
    w.offset=0;
    assert(recovery_session_receive(&receiver,&plain)==-1&&receiver.failed&&!plain.data);
    recovery_session_free(&receiver);
    /* Ciphertext alteration: tag must reject before exposing any plaintext. */
    peer_init(&receiver,&stream,key);w.offset=0;w.bytes.data[4]^=1;
    assert(recovery_session_receive(&receiver,&plain)==-1&&receiver.failed&&!plain.data);
    w.bytes.data[4]^=1;recovery_session_free(&receiver);
    /* A header length change must also fail and poison the session. */
    peer_init(&receiver,&stream,key);w.offset=0;w.bytes.data[3]-=1;
    assert(recovery_session_receive(&receiver,&plain)==-1&&receiver.failed&&!plain.data);
    recovery_session_free(&receiver);recovery_session_free(&sender);recovery_buffer_free(&w.bytes);
    return 0;
}
