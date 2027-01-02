/* Compile against the public header and dynamically link the release library. */
#include "gmkit.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
#define GMKIT_ASSERT_CODE(name, code) static_assert(name == code, #name)
#else
#define GMKIT_ASSERT_CODE(name, code) _Static_assert(name == code, #name)
#endif
GMKIT_ASSERT_CODE(GMKIT_MSG_DATA, 1);
GMKIT_ASSERT_CODE(GMKIT_MSG_SIGNED, 2);
GMKIT_ASSERT_CODE(GMKIT_MSG_ENVELOPED, 3);
GMKIT_ASSERT_CODE(GMKIT_MSG_SIGNED_AND_ENVELOPED, 4);
GMKIT_ASSERT_CODE(GMKIT_MSG_ENCRYPTED, 5);
GMKIT_ASSERT_CODE(GMKIT_MSG_AGREEMENT, 6);
GMKIT_ASSERT_CODE(GMKIT_MSG_DIGESTED, 7);
GMKIT_ASSERT_CODE(GMKIT_MSG_AUTH_ENVELOPED, 8);
GMKIT_ASSERT_CODE(GMKIT_AGREEMENT_POINT, 1);
GMKIT_ASSERT_CODE(GMKIT_AGREEMENT_CERTIFICATE, 2);
GMKIT_ASSERT_CODE(GMKIT_AGREEMENT_USER_ID, 3);
GMKIT_ASSERT_CODE(GMKIT_AGREEMENT_INITIATOR, 4);
GMKIT_ASSERT_CODE(GMKIT_AGREEMENT_RESPONDER, 5);
GMKIT_ASSERT_CODE(GMKIT_AGREEMENT_HID, 6);
#undef GMKIT_ASSERT_CODE

#define BUF(a) (a), (uint32_t)sizeof(a)
#define EMPTY NULL, 0

static void check_zero(const uint8_t *p, uint32_t n) {
    for (uint32_t i=0; i<n; ++i) assert(p[i] == 0);
}

static void check_messages(const uint8_t *sk, const uint8_t *pk) {
    static const uint8_t abc[] = {'a','b','c'};
    static const uint8_t name[] = {0x30,0x00};
    static const uint8_t serial[] = {0x80};
    static const uint8_t expected[] = {0x30,0x06,0x30,0x00,0x02,0x02,0x00,0x80};
    uint8_t der[1024], info[3], out[32], identifier[sizeof expected];
    int32_t n = gmkit_v1_message_data(GMKIT_MSG_SM2, BUF(abc), BUF(der));
    assert(n > 0);
    assert(gmkit_v1_message_info(der, n, BUF(info)) == 3);
    assert(info[0] == GMKIT_MSG_SM2 && info[1] == GMKIT_MSG_DATA && info[2] == 0);
    assert(gmkit_v1_message_read_data(GMKIT_MSG_SM2, der, n, BUF(out)) == 3);
    assert(!memcmp(out, abc, sizeof abc));
    assert(gmkit_v1_message_read_data(GMKIT_MSG_SM9, der, n, BUF(out)) == GMKIT_INVALID);
    check_zero(BUF(out));

    const uint8_t cbc_key[17] = {0};
    const uint32_t bad_lengths[] = {0, 15, 17};
    n = gmkit_v1_message_encrypt_cbc(GMKIT_MSG_SM2, cbc_key, 16, BUF(abc), BUF(der));
    assert(n > 0);
    for (size_t i = 0; i < sizeof bad_lengths / sizeof bad_lengths[0]; ++i) {
        assert(gmkit_v1_message_decrypt_cbc(GMKIT_MSG_SM2, cbc_key, bad_lengths[i],
            der, n, BUF(out)) == GMKIT_INVALID);
        check_zero(BUF(out));
    }

    n = gmkit_v1_message_digest(GMKIT_MSG_SM9, GMKIT_MSG_ATTACHED, BUF(abc), BUF(der));
    assert(n == 89);
    assert(gmkit_v1_message_info(der, n, BUF(info)) == 3);
    assert(info[0] == GMKIT_MSG_SM9 && info[1] == GMKIT_MSG_DIGESTED && info[2] == 2);
    assert(gmkit_v1_message_digest_verify(GMKIT_MSG_SM9, GMKIT_MSG_ATTACHED,
        der, n, EMPTY, BUF(out)) == 1 && out[0] == 1);
    assert(gmkit_v1_message_read_digest(GMKIT_MSG_SM9, der, n, BUF(out)) == 3);
    assert(!memcmp(out, abc, sizeof abc));
    der[n - 1] ^= 1;
    assert(gmkit_v1_message_read_digest(GMKIT_MSG_SM9, der, n, BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));

    assert(gmkit_v1_message_sm2_identifier(BUF(name), BUF(serial), BUF(identifier)) == 8);
    assert(!memcmp(identifier, expected, sizeof expected));
    n = gmkit_v1_message_sm2_sign(GMKIT_MSG_ATTACHED, GMKIT_MSG_DIGEST_ATTR,
        sk, 32, EMPTY, BUF(identifier), BUF(abc), BUF(der));
    assert(n > 0);
    assert(gmkit_v1_message_sm2_verify(GMKIT_MSG_ATTACHED, pk, 65, EMPTY,
        BUF(identifier), der, n, EMPTY, BUF(out)) == 1 && out[0] == 1);
    assert(gmkit_v1_message_sm2_verify(GMKIT_MSG_ATTACHED, pk, 65, EMPTY,
        BUF(abc), der, n, EMPTY, BUF(out)) == GMKIT_INVALID);
    check_zero(BUF(out));
    assert(gmkit_v1_message_sm2_read_signed(pk, 65, EMPTY, BUF(identifier), der, n, BUF(out)) == 3);
    assert(!memcmp(out, abc, sizeof abc));
    assert(gmkit_v1_message_sm2_read_signed(pk, 65, BUF(abc), BUF(identifier),
        der, n, BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));

    n = gmkit_v1_message_sm2_seal(GMKIT_MSG_AUTH_ENVELOPED, pk, 65,
        BUF(identifier), BUF(abc), BUF(der));
    assert(n > 0);
    assert(gmkit_v1_message_info(der, n, BUF(info)) == 3);
    assert(info[0] == GMKIT_MSG_SM2 && info[1] == GMKIT_MSG_AUTH_ENVELOPED && info[2] == 1);
    assert(gmkit_v1_message_sm2_open(GMKIT_MSG_AUTH_ENVELOPED, sk, 32,
        BUF(identifier), der, n, BUF(out)) == 3);
    assert(!memcmp(out, abc, sizeof abc));
    der[n - 1] ^= 1;
    assert(gmkit_v1_message_sm2_open(GMKIT_MSG_AUTH_ENVELOPED, sk, 32,
        BUF(identifier), der, n, BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));

    n = gmkit_v1_message_sm2_sign_and_seal(GMKIT_MSG_NO_ATTRS, sk, 32, EMPTY,
        BUF(identifier), pk, 65, BUF(identifier), BUF(abc), BUF(der));
    assert(n > 0);
    assert(gmkit_v1_message_sm2_open_signed(pk, 65, EMPTY, BUF(identifier),
        sk, 32, BUF(identifier), der, n, BUF(out)) == 3);
    assert(!memcmp(out, abc, sizeof abc));
    assert(gmkit_v1_message_sm2_open_signed(pk, 65, BUF(abc), BUF(identifier),
        sk, 32, BUF(identifier), der, n, BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));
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
    check_messages(sk, pk);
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
    assert(gmkit_v1_sm4_decrypt(GMKIT_GCM, GMKIT_NONE, 17, BUF(key), BUF(nonce),
        EMPTY, EMPTY, BUF(out)) == GMKIT_INVALID);
    assert(gmkit_v1_sm4_decrypt(GMKIT_CCM, GMKIT_NONE, 5, BUF(key), BUF(nonce),
        EMPTY, EMPTY, BUF(out)) == GMKIT_INVALID);
    assert(gmkit_v1_sm4_decrypt(GMKIT_CCM, GMKIT_NONE, 16, BUF(key), BUF(nonce),
        EMPTY, EMPTY, BUF(out)) == GMKIT_AUTH_FAILED);
    check_zero(BUF(out));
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
