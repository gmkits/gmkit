/* Compile against the public header and dynamically link the release library. */
#include "gmkit.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define BUF(a) (a), (uint32_t)sizeof(a)
#define EMPTY NULL, 0

static void check_zero(const uint8_t *p, uint32_t n) {
    for (uint32_t i=0; i<n; ++i) assert(p[i] == 0);
}

int main(void) {
    static const uint8_t abc[] = {'a','b','c'};
    static const uint8_t digest[] = {
        0x66,0xc7,0xf0,0xf4,0x62,0xee,0xed,0xd9,0xd1,0xf2,0xd4,0x6b,0xdc,0x10,0xe4,0xe2,
        0x41,0x67,0xc4,0x87,0x5c,0xf2,0xf7,0xa2,0x29,0x7d,0xa0,0x2b,0x8f,0x4b,0xa8,0xe0
    };
    uint8_t out[160], sk[32], pk[65], sig[64], ct[100];
    assert(gmkit_abi_version() == 1);
    assert(gmkit_v1_sm3(BUF(abc), BUF(out)) == 32);
    assert(memcmp(digest,out,32) == 0);
    check_zero(out+32,128);
    assert(gmkit_v1_sm3(EMPTY, BUF(out)) == 32);
    assert(gmkit_v1_sm3(NULL, 1, BUF(out)) == GMKIT_INVALID);
    check_zero(BUF(out));
    assert(gmkit_v1_sm3(BUF(abc), EMPTY) == GMKIT_BUFFER_SMALL);
    assert(gmkit_v1_sm3(BUF(abc), NULL, 32) == GMKIT_INVALID);
    memset(out,0xaa,sizeof(out));
    assert(gmkit_v1_sm3(BUF(abc), out, 31) == GMKIT_BUFFER_SMALL);
    check_zero(out,31);
    assert(out[31] == 0xaa);
    assert(gmkit_v1_sm3(out+1,3,out,32) == GMKIT_INVALID);
    check_zero(out,32);
    assert(gmkit_v1_sm2_generate(BUF(sk)) == 32);
    assert(gmkit_v1_sm2_public(BUF(sk), BUF(pk)) == 65 && pk[0] == 4);
    assert(gmkit_v1_sm2_sign(BUF(sk), EMPTY, BUF(abc), BUF(sig)) == 64);
    assert(gmkit_v1_sm2_verify(BUF(pk), EMPTY, BUF(abc), BUF(sig), BUF(out)) == 1 && out[0] == 1);
    sig[0] ^= 1;
    assert(gmkit_v1_sm2_verify(BUF(pk), EMPTY, BUF(abc), BUF(sig), BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));
    assert(gmkit_v1_sm2_encrypt(BUF(pk), BUF(abc), BUF(ct)) == 100);
    assert(gmkit_v1_sm2_decrypt(BUF(sk), BUF(ct), BUF(out)) == 3 && !memcmp(out,abc,3));
    ct[80] ^= 1;
    assert(gmkit_v1_sm2_decrypt(BUF(sk), BUF(ct), BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));
    const uint8_t key[16] = {0}, nonce[12] = {0}, iv[16] = {0};
    uint8_t protected_data[19];
    assert(gmkit_v1_sm4_encrypt(GMKIT_GCM,GMKIT_NONE,16,BUF(key),BUF(nonce),BUF(abc),BUF(abc),BUF(protected_data)) == 19);
    assert(gmkit_v1_sm4_decrypt(GMKIT_GCM,GMKIT_NONE,16,BUF(key),BUF(nonce),BUF(abc),BUF(protected_data),BUF(out)) == 3);
    assert(!memcmp(out,abc,3));
    protected_data[15] ^= 1;
    assert(gmkit_v1_sm4_decrypt(GMKIT_GCM,GMKIT_NONE,16,BUF(key),BUF(nonce),BUF(abc),BUF(protected_data),BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));
    assert(gmkit_v1_zuc128(BUF(key), BUF(iv), BUF(abc), BUF(out)) == 3);
    assert(out[0] == (0x27 ^ 'a'));
    assert(gmkit_v1_eia3(0,32,0,1,BUF(key),BUF(abc),BUF(out)) == GMKIT_INVALID);
    assert(gmkit_v1_sm9_kem_to_der(BUF(abc),BUF(out)) == GMKIT_INVALID);
    /* Only this test's disposable key is kept in the caller's memory. */
    for (volatile uint8_t *p=sk; p!=sk+sizeof(sk); ++p) *p=0;
    puts("GMKit native C ABI passed");
    return 0;
}
