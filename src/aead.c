#include "aead.h"
#include "chacha.h"
#include "poly1305.h"
#include "crypto.h"
#include "buffer.h"
static int append_padded(recovery_buffer *buffer, const void *data, size_t size) {
    const uint8_t zeros[16]={0};
    if(recovery_buffer_append(buffer,data,size))return -1;
    return recovery_buffer_append(buffer,zeros,(16-size%16)%16);
}
static int authenticate(const uint8_t key[32],const uint8_t nonce[12],const void *aad,size_t aad_size,
    const void *cipher,size_t size,uint8_t tag[16]) {
    uint8_t block[64],lengths[16];
    recovery_buffer input={0};int result=-1;
    recovery_chacha_block(key,nonce,0,block);
    for(unsigned i=0;i<8;++i){lengths[i]=(uint8_t)((uint64_t)aad_size>>(8*i));lengths[8+i]=(uint8_t)((uint64_t)size>>(8*i));}
    if(append_padded(&input,aad,aad_size)||append_padded(&input,cipher,size)||
       recovery_buffer_append(&input,lengths,sizeof(lengths)))goto done;
    result=recovery_poly1305(block,input.data,input.size,tag);
done:
    recovery_zero(block,sizeof(block));recovery_buffer_free(&input);return result;
}
int recovery_aead_encrypt(const uint8_t key[32], const uint8_t nonce[12], const void *aad, size_t aad_size,
    const void *plain, size_t size, void *cipher, uint8_t tag[16]) {
    if(!key||!nonce||(!aad&&aad_size)||(!plain&&size)||(!cipher&&size)||!tag)return -1;
    if(recovery_chacha_xor(key,nonce,1,plain,cipher,size))return -1;
    if(authenticate(key,nonce,aad,aad_size,cipher,size,tag)){
        if(size) recovery_zero(cipher,size);
        return -1;
    }
    return 0;
}
int recovery_aead_decrypt(const uint8_t key[32], const uint8_t nonce[12], const void *aad, size_t aad_size,
    const void *cipher, size_t size, const uint8_t tag[16], void *plain) {
    if(!key||!nonce||(!aad&&aad_size)||(!cipher&&size)||(!plain&&size)||!tag)return -1;
    uint8_t expected[16];
    if(authenticate(key,nonce,aad,aad_size,cipher,size,expected))return -1;
    unsigned difference=0;
    for(unsigned i=0;i<16;++i)difference|=expected[i]^tag[i];
    recovery_zero(expected,sizeof(expected));
    if(difference)return -1;
    return recovery_chacha_xor(key,nonce,1,cipher,plain,size);
}
