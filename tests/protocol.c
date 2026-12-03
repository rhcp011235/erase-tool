#ifdef NDEBUG
#undef NDEBUG
#endif
#include "opack.h"
#include "opack_decode.h"
#include "framing.h"
#include "l2cap.h"
#include "hci.h"
#include "channel.h"
#include "sdu.h"
#include "crypto.h"
#include "bignum.h"
#include "srp_group.h"
#include "chacha.h"
#include "poly1305.h"
#include <assert.h>
#include <string.h>
#include <limits.h>
static void integers(void) {
    const int64_t cases[] = {INT64_MIN, INT32_MIN, -32769, -32768, -129, -128, -2, -1, 0, 39, 40, 127, 128, 32767, 32768, INT32_MAX, INT64_MAX};
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
        recovery_buffer b = {0};
        assert(!recovery_opack_integer(&b, cases[i]));
        recovery_value *v = recovery_opack_decode(b.data, b.size);
        assert(v && v->type == OP_INTEGER && v->integer == cases[i]);
        recovery_value_free(v); recovery_buffer_free(&b);
    }
    recovery_buffer b = {0};
    const uint8_t expected[] = {0x31, 0x00, 0x01};
    assert(!recovery_opack_integer(&b, 256));
    assert(b.size == sizeof(expected) && !memcmp(b.data, expected, sizeof(expected)));
    recovery_buffer_free(&b);
}
static void references(void) {
    const uint8_t message[] = {0xd4, 0x43, 'a','b','c', 0xa0, 0x30,0x7f,0xa1};
    recovery_value *value = recovery_opack_decode(message,sizeof(message));
    assert(value && value->count == 4);
    assert(value->children[1]->type == OP_STRING && value->children[1]->size == 3);
    assert(!memcmp(value->children[1]->bytes,"abc",3));
    assert(value->children[3]->type == OP_INTEGER && value->children[3]->integer == 127);
    recovery_value_free(value);
    const uint8_t extended[] = {0xd2,0x41,'x',0xc1,0};
    value=recovery_opack_decode(extended,sizeof(extended));
    assert(value && value->children[1]->bytes[0]=='x');recovery_value_free(value);
    const uint8_t invalid[] = {0xa0};assert(!recovery_opack_decode(invalid,sizeof(invalid)));
}
static void payloads(void) {
    const uint8_t wire[] = {0xe1, 0x43, '_', 'p', 'd', 0x72, 6, 1};
    recovery_value *v = recovery_opack_decode(wire, sizeof(wire));
    const recovery_value *pd = recovery_dictionary_get(v, "_pd");
    assert(pd && pd->type == OP_DATA && pd->size == 2 && pd->bytes[0] == 6);
    recovery_value_free(v);
    for (size_t n = 0; n < sizeof(wire); ++n) assert(!recovery_opack_decode(wire, n));
    const uint8_t indefinite[] = {0xef, 0x41, 'x', 0xdf, 1, 2, 3, 3};
    v = recovery_opack_decode(indefinite, sizeof(indefinite));
    pd = recovery_dictionary_get(v, "x");
    assert(pd && pd->type == OP_ARRAY && pd->count == 2);
    recovery_value_free(v);
    uint8_t data[600]; memset(data, 0xa5, sizeof(data));
    recovery_buffer encoded = {0}, decoded = {0};
    assert(!recovery_tlv_append(&encoded, 3, data, sizeof(data)));
    assert(encoded.size == 606 && encoded.data[1] == 255 && encoded.data[258] == 255);
    assert(recovery_tlv_find(encoded.data, encoded.size, 3, &decoded) == 1);
    assert(decoded.size == sizeof(data) && !memcmp(decoded.data, data, sizeof(data)));
    recovery_buffer_free(&decoded);
    assert(recovery_tlv_find(encoded.data, encoded.size - 1, 3, &decoded) == -1);
    assert(!decoded.data);
    recovery_buffer_free(&encoded);
}
typedef struct { recovery_acl_reassembler state; int messages; } acl_test;
static void received(void *context, uint16_t cid, const uint8_t *data, size_t size) {
    acl_test *test = context;
    assert(cid == 0x40 && size == 7 && !memcmp(data, "example", 7));
    ++test->messages;
}
static int sent(void *context, const void *data, size_t size) {
    acl_test *test = context;
    return recovery_acl_receive(&test->state, data, size, received, test);
}
static void acl(void) {
    acl_test test = {0}; test.state.handle = 5;
    assert(!recovery_l2cap_send(5, 0x40, 4, "example", 7, sent, &test));
    assert(test.messages == 1 && !test.state.expected);
    const uint8_t orphan[] = {5, 0x10, 1, 0, 0};
    assert(recovery_acl_receive(&test.state, orphan, sizeof(orphan), received, &test) == -1);
    uint8_t request[14];
    const uint8_t expected[] = {0x14,1,10,0,0x82,0,0x40,0,0,8,0xf7,0,0x20,0};
    assert(!recovery_l2cap_connect_request(1, 0x82, 0x40, 2048, 247, 32, request));
    assert(!memcmp(request, expected, sizeof(expected)));
    recovery_acl_reassembler_free(&test.state);
}
static void connections(void) {
    const uint8_t address[] = {1,2,3,4,5,6};
    uint8_t command[25];
    assert(!recovery_hci_create_connection(address, 1, command));
    assert(command[5] == 1 && !memcmp(command + 6, address, 6));
    const uint8_t event[] = {0x3e,19,1,0,5,0,0,1,1,2,3,4,5,6,24,0,0,0,0x90,1,0};
    recovery_hci_connection connection;
    assert(recovery_hci_connection_complete(event, sizeof(event), &connection) == 1);
    assert(connection.handle == 5 && connection.interval == 24 && connection.supervision_timeout == 400);
    assert(!memcmp(connection.address, address, 6));
    for (size_t i = 0; i < sizeof(event); ++i)
        assert(recovery_hci_connection_complete(event, i, &connection) == -1);
}
static void channels(void) {
    recovery_channel channel;
    recovery_channel_begin(&channel, 1, 0x40);
    const uint8_t reply[] = {0x15,1,10,0,0x41,0,0,8,0xf7,0,1,0,0,0};
    assert(recovery_channel_signal(&channel, reply, sizeof(reply)) == 1);
    assert(channel.open && channel.remote_cid == 0x41 && channel.peer_mtu == 2048);
    assert(recovery_channel_take_credit(&channel) == 1);
    assert(recovery_channel_take_credit(&channel) == 0);
    const uint8_t credit[] = {0x16,2,4,0,0x41,0,2,0};
    assert(recovery_channel_signal(&channel, credit, sizeof(credit)) == 1);
    assert(channel.credits == 2);
    const uint8_t disconnect[] = {6,3,4,0,0x40,0,0x41,0};
    assert(recovery_channel_signal(&channel, disconnect, sizeof(disconnect)) == 1);
    assert(!channel.open && recovery_channel_take_credit(&channel) == -1);
}
static void sdus(void) {
    uint8_t bytes[600]; memset(bytes, 0x5a, sizeof(bytes));
    recovery_sdu_sender sender = {bytes, sizeof(bytes), 0, 0, 0};
    recovery_sdu_receiver receiver = {0}; receiver.mtu = 2048; receiver.mps = 247;
    recovery_buffer packet = {0}; int count = 0, result = 0;
    while (recovery_sdu_next(&sender, 247, &packet) == 1) {
        result = recovery_sdu_receive(&receiver, packet.data, packet.size);
        assert(result >= 0); ++count;
    }
    assert(count == 3 && result == 1 && receiver.data.size == sizeof(bytes));
    assert(!memcmp(receiver.data.data, bytes, sizeof(bytes)));
    recovery_buffer_free(&packet); recovery_sdu_free(&receiver);
}
static void hashing(void) {
    const uint8_t sha_expected[64] = {
        0xdd,0xaf,0x35,0xa1,0x93,0x61,0x7a,0xba,0xcc,0x41,0x73,0x49,0xae,0x20,0x41,0x31,
        0x12,0xe6,0xfa,0x4e,0x89,0xa9,0x7e,0xa2,0x0a,0x9e,0xee,0xe6,0x4b,0x55,0xd3,0x9a,
        0x21,0x92,0x99,0x2a,0x27,0x4f,0xc1,0xa8,0x36,0xba,0x3c,0x23,0xa3,0xfe,0xeb,0xbd,
        0x45,0x4d,0x44,0x23,0x64,0x3c,0xe8,0x0e,0x2a,0x9a,0xc9,0x4f,0xa5,0x4c,0xa4,0x9f};
    uint8_t output[64];
    assert(!recovery_sha512("abc", 3, output));
    assert(!memcmp(output, sha_expected, 64));
    const uint8_t hmac_expected[] = {
        0x87,0xaa,0x7c,0xde,0xa5,0xef,0x61,0x9d,0x4f,0xf0,0xb4,0x24,0x1a,0x1d,0x6c,0xb0,
        0x23,0x79,0xf4,0xe2,0xce,0x4e,0xc2,0x78,0x7a,0xd0,0xb3,0x05,0x45,0xe1,0x7c,0xde,
        0xda,0xa8,0x33,0xb7,0xd6,0xb8,0xa7,0x02,0x03,0x8b,0x27,0x4e,0xae,0xa3,0xf4,0xe4,
        0xbe,0x9d,0x91,0x4e,0xeb,0x61,0xf1,0x70,0x2e,0x69,0x6c,0x20,0x3a,0x12,0x68,0x54};
    uint8_t hmac_key[20]; memset(hmac_key, 0x0b, sizeof(hmac_key));
    assert(!recovery_hmac512(hmac_key, sizeof(hmac_key), "Hi There", 8, output));
    assert(!memcmp(output, hmac_expected, 64));
    recovery_zero(output, sizeof(output));
    for (size_t i = 0; i < sizeof(output); ++i) assert(!output[i]);
}
static void arithmetic(void) {
    recovery_bn modulus, a = {{2}}, b = {{3}}, result;
    assert(!recovery_bn_import(&modulus, recovery_srp_modulus, sizeof(recovery_srp_modulus)));
    recovery_bn_mod_mul(&result, &a, &b, &modulus);
    assert(result.word[0] == 6);
    uint8_t exponent = 10;
    recovery_bn_mod_pow(&result, &a, &exponent, 1, &modulus);
    assert(result.word[0] == 1024);
    recovery_bn_mod_sub(&result, &a, &b, &modulus);
    recovery_bn_mod_add(&result, &result, &b, &modulus);
    assert(!recovery_bn_compare(&result, &a));
    uint8_t exported[384]; recovery_bn_export(&modulus, exported);
    assert(!memcmp(exported, recovery_srp_modulus, sizeof(exported)));
}
static void chacha(void) {
    uint8_t key[32], nonce[12] = {0,0,0,9,0,0,0,0x4a,0,0,0,0}, block[64];
    for (unsigned i=0;i<32;++i) key[i]=(uint8_t)i;
    const uint8_t expected[64] = {
        0x10,0xf1,0xe7,0xe4,0xd1,0x3b,0x59,0x15,0x50,0x0f,0xdd,0x1f,0xa3,0x20,0x71,0xc4,
        0xc7,0xd1,0xf4,0xc7,0x33,0xc0,0x68,0x03,0x04,0x22,0xaa,0x9a,0xc3,0xd4,0x6c,0x4e,
        0xd2,0x82,0x64,0x46,0x07,0x9f,0xaa,0x09,0x14,0xc2,0xd7,0x05,0xd9,0x8b,0x02,0xa2,
        0xb5,0x12,0x9c,0xd1,0xde,0x16,0x4e,0xb9,0xcb,0xd0,0x83,0xe8,0xa2,0x50,0x3c,0x4e};
    recovery_chacha_block(key,nonce,1,block); assert(!memcmp(block,expected,64));
}
static void poly1305(void) {
    const uint8_t key[32]={0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
        0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b};
    const uint8_t expected[16]={0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9};
    uint8_t tag[16];
    assert(!recovery_poly1305(key,"Cryptographic Forum Research Group",34,tag));
    assert(!memcmp(tag,expected,16));
}
int main(void) { integers(); references(); payloads(); acl(); connections(); channels(); sdus(); hashing(); arithmetic(); chacha(); poly1305(); return 0; }
