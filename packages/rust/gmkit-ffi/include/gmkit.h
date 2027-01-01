/* GMKit one-shot byte API, v1. Separate from the SM9 handle-based JNI/FFM ABI.
 *
 * Each input is (const uint8_t *, uint32_t length), followed by exactly one
 * (uint8_t *out, uint32_t capacity). Lengths are bytes except 'bits'.
 * Pass live contiguous allocations. NULL is legal only with size zero.
 * Inputs may alias each other but MUST NOT overlap the writable output.
 * No pointer may be retained or concurrently changed during a call.
 * Return: number of bytes written (including zero), or a negative status.
 * Any valid output is cleared on failure. The unused tail is zero on success.
 * Never process output after a negative return. Wipe key/plaintext buffers.
 * Every native span is limited to 16 MiB + 4096 bytes. In Wasm use the single
 * scratch region only, and do not call back into an active instance.
 */
#ifndef GMKIT_V1_H
#define GMKIT_V1_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

enum gmkit_status {
    GMKIT_INVALID = -1, GMKIT_AUTH_FAILED = -2, GMKIT_BUFFER_SMALL = -3,
    GMKIT_RNG_FAILED = -4, GMKIT_INTERNAL = -5
};
enum gmkit_sm4_mode {
    GMKIT_ECB = 1, GMKIT_CBC, GMKIT_CTR, GMKIT_CFB, GMKIT_OFB, GMKIT_GCM, GMKIT_CCM
};
enum gmkit_padding { GMKIT_NONE = 0, GMKIT_PKCS7 = 1, GMKIT_ZERO = 2 };

#define GMKIT_IN(name) const uint8_t *name, uint32_t name##_len
#define GMKIT_OUT uint8_t *out, uint32_t capacity
uint32_t gmkit_abi_version(void);
int32_t gmkit_v1_sm3(GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_hmac_sm3(GMKIT_IN(key), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_hkdf_sm3(uint32_t length, GMKIT_IN(ikm), GMKIT_IN(salt), GMKIT_IN(info), GMKIT_OUT);

int32_t gmkit_v1_zuc128(GMKIT_IN(key), GMKIT_IN(iv), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_eea3(uint32_t count, uint32_t bearer, uint32_t direction, uint32_t bits,
                      GMKIT_IN(key), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_eia3(uint32_t count, uint32_t bearer, uint32_t direction, uint32_t bits,
                      GMKIT_IN(key), GMKIT_IN(data), GMKIT_OUT);

/* GCM and CCM require an explicit tag length. Encrypt returns ciphertext || tag.
 * Supply the same tag length and combined bytes for decryption.
 * Other modes require tag_len=0, aad_len=0. ECB requires iv_len=0. */
int32_t gmkit_v1_sm4_encrypt(uint32_t mode, uint32_t padding, uint32_t tag_len,
    GMKIT_IN(key), GMKIT_IN(iv), GMKIT_IN(aad), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_sm4_decrypt(uint32_t mode, uint32_t padding, uint32_t tag_len,
    GMKIT_IN(key), GMKIT_IN(iv), GMKIT_IN(aad), GMKIT_IN(data), GMKIT_OUT);

/* Private keys: 32 bytes. Public output: uncompressed SEC1 (65 bytes).
 * Signature: raw r || s (64 bytes). Empty id selects 1234567812345678.
 * Verify returns length 1 with out[0]=1 on success. Cipher order is C1C3C2. */
int32_t gmkit_v1_sm2_generate(GMKIT_OUT);
int32_t gmkit_v1_sm2_public(GMKIT_IN(sk), GMKIT_OUT);
int32_t gmkit_v1_sm2_sign(GMKIT_IN(sk), GMKIT_IN(id), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_sm2_verify(GMKIT_IN(pk), GMKIT_IN(id), GMKIT_IN(data), GMKIT_IN(signature), GMKIT_OUT);
int32_t gmkit_v1_sm2_encrypt(GMKIT_IN(pk), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_sm2_decrypt(GMKIT_IN(sk), GMKIT_IN(data), GMKIT_OUT);

/* SM9 public inputs use master public PEM, private inputs use encrypted user
 * PEM and password bytes. Standard XOR/SM3 IBE. KEM conversion is public only. */
int32_t gmkit_v1_sm9_kem_to_der(GMKIT_IN(point), GMKIT_OUT);
int32_t gmkit_v1_sm9_kem_from_der(GMKIT_IN(der), GMKIT_OUT);
int32_t gmkit_v1_sm9_verify(GMKIT_IN(pem), GMKIT_IN(id), GMKIT_IN(data), GMKIT_IN(signature), GMKIT_OUT);
int32_t gmkit_v1_sm9_sign(GMKIT_IN(pem), GMKIT_IN(password), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_sm9_encrypt(GMKIT_IN(pem), GMKIT_IN(id), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_sm9_decrypt(GMKIT_IN(pem), GMKIT_IN(password), GMKIT_IN(id), GMKIT_IN(data), GMKIT_OUT);

#ifdef __wasm32__
uint8_t *gmkit_v1_buffer(void);
uint32_t gmkit_v1_capacity(void);
void gmkit_v1_clear(void);
#endif
#undef GMKIT_IN
#undef GMKIT_OUT
#ifdef __cplusplus
}
#endif
#endif
