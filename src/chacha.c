#include "chacha.h"
#include "crypto.h"
#include <string.h>
static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
static uint32_t rotate(uint32_t x, unsigned n) { return x << n | x >> (32-n); }
static void quarter(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d = rotate(*d ^ *a,16);
    *c += *d; *b = rotate(*b ^ *c,12);
    *a += *b; *d = rotate(*d ^ *a,8);
    *c += *d; *b = rotate(*b ^ *c,7);
}
void recovery_chacha_block(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, uint8_t out[64]) {
    uint32_t initial[16] = {0x61707865,0x3320646e,0x79622d32,0x6b206574};
    for (unsigned i=0;i<8;++i) initial[4+i]=word(key+4*i);
    initial[12]=counter;
    for (unsigned i=0;i<3;++i) initial[13+i]=word(nonce+4*i);
    uint32_t state[16]; memcpy(state,initial,sizeof(state));
    for (unsigned round=0;round<10;++round) {
        quarter(state,state+4,state+8,state+12); quarter(state+1,state+5,state+9,state+13);
        quarter(state+2,state+6,state+10,state+14); quarter(state+3,state+7,state+11,state+15);
        quarter(state,state+5,state+10,state+15); quarter(state+1,state+6,state+11,state+12);
        quarter(state+2,state+7,state+8,state+13); quarter(state+3,state+4,state+9,state+14);
    }
    for (unsigned i=0;i<16;++i) {
        uint32_t value=state[i]+initial[i];
        for(unsigned j=0;j<4;++j) out[4*i+j]=(uint8_t)(value>>(8*j));
    }
    recovery_zero(state,sizeof(state)); recovery_zero(initial,sizeof(initial));
}
int recovery_chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
    const void *input, void *output, size_t size) {
    if (!key || !nonce || (!input && size) || (!output && size) ||
        (size/64 + (size%64 != 0)) > (uint64_t)UINT32_MAX-counter+1) return -1;
    const uint8_t *p=input; uint8_t *q=output, block[64];
    while(size) {
        recovery_chacha_block(key,nonce,counter++,block);
        size_t length=size>64?64:size;
        for(size_t i=0;i<length;++i) q[i]=p[i]^block[i];
        p+=length;q+=length;size-=length;
    }
    recovery_zero(block,sizeof(block));return 0;
}
