#include "poly1305.h"
#include "crypto.h"
#include <string.h>
typedef struct { uint32_t v[5]; } number;
static const number prime = {{0xfffffffb,0xffffffff,0xffffffff,0xffffffff,3}};
static void add(number *out, const number *a, const number *b) {
    number sum, reduced;
    uint64_t carry=0, borrow=0;
    for(unsigned i=0;i<5;++i) {
        carry+=(uint64_t)a->v[i]+b->v[i];sum.v[i]=(uint32_t)carry;carry>>=32;
    }
    for(unsigned i=0;i<5;++i) {
        uint64_t x=sum.v[i], y=(uint64_t)prime.v[i]+borrow;
        reduced.v[i]=(uint32_t)(x-y);borrow=x<y;
    }
    uint32_t mask=0u-(uint32_t)(borrow==0);
    for(unsigned i=0;i<5;++i) out->v[i]=(reduced.v[i]&mask)|(sum.v[i]&~mask);
    recovery_zero(&sum,sizeof(sum));recovery_zero(&reduced,sizeof(reduced));
}
static void multiply(number *out, const number *a, const number *b) {
    number sum={{0}}, factor=*a, combined;
    for(unsigned bit=0;bit<128;++bit) {
        add(&combined,&sum,&factor);
        uint32_t mask=0u-((b->v[bit/32]>>(bit%32))&1);
        for(unsigned i=0;i<5;++i) sum.v[i]=(combined.v[i]&mask)|(sum.v[i]&~mask);
        add(&factor,&factor,&factor);
    }
    *out=sum;
    recovery_zero(&sum,sizeof(sum));recovery_zero(&factor,sizeof(factor));recovery_zero(&combined,sizeof(combined));
}
static uint32_t word(const uint8_t *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
int recovery_poly1305(const uint8_t key[32], const void *data, size_t size, uint8_t tag[16]) {
    if(!key||(!data&&size)||!tag)return -1;
    uint8_t clamped[16];memcpy(clamped,key,16);
    clamped[3]&=15;clamped[7]&=15;clamped[11]&=15;clamped[15]&=15;
    clamped[4]&=252;clamped[8]&=252;clamped[12]&=252;
    number r={{0}}, h={{0}};
    for(unsigned i=0;i<4;++i)r.v[i]=word(clamped+4*i);
    const uint8_t *p=data;
    while(size) {
        size_t length=size>16?16:size;
        uint8_t block[20]={0};memcpy(block,p,length);block[length]=1;
        number value;
        for(unsigned i=0;i<5;++i)value.v[i]=word(block+4*i);
        add(&h,&h,&value);multiply(&h,&h,&r);
        recovery_zero(&value,sizeof(value));recovery_zero(block,sizeof(block));
        p+=length;size-=length;
    }
    uint64_t carry=0;
    for(unsigned i=0;i<4;++i) {
        carry+=(uint64_t)h.v[i]+word(key+16+4*i);
        uint32_t value=(uint32_t)carry;carry>>=32;
        for(unsigned j=0;j<4;++j)tag[4*i+j]=(uint8_t)(value>>(8*j));
    }
    recovery_zero(clamped,sizeof(clamped));recovery_zero(&h,sizeof(h));recovery_zero(&r,sizeof(r));return 0;
}
