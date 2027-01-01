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

/* GCM requires a 12-16 byte nonce and a 12-16 byte tag. CCM requires a 7-13
 * byte nonce and an even tag length from 4 to 16 bytes. Set tag_len explicitly.
 * Encrypt returns ciphertext || tag. Supply the same tag_len for decryption.
 * Invalid parameters return GMKIT_INVALID. With valid parameters, combined
 * input shorter than tag_len returns GMKIT_AUTH_FAILED.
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

/* DER ContentInfo extensions. The family selects GB/T 35275-2026 (SM2) or
 * GB/T 47471-2026 (SM9). These local codes are NOT algorithm or OID arcs. */
enum gmkit_message_family { GMKIT_MSG_SM2 = 2, GMKIT_MSG_SM9 = 9 };
enum gmkit_message_kind {
    GMKIT_MSG_DATA = 1,
    GMKIT_MSG_SIGNED = 2,
    GMKIT_MSG_ENVELOPED = 3,
    GMKIT_MSG_SIGNED_AND_ENVELOPED = 4,
    GMKIT_MSG_ENCRYPTED = 5,
    GMKIT_MSG_AGREEMENT = 6,
    GMKIT_MSG_DIGESTED = 7,
    GMKIT_MSG_AUTH_ENVELOPED = 8
};
enum gmkit_message_content { GMKIT_MSG_ATTACHED = 0, GMKIT_MSG_DETACHED = 1 };
enum gmkit_message_attrs { GMKIT_MSG_NO_ATTRS = 0, GMKIT_MSG_DIGEST_ATTR = 1 };
enum gmkit_agreement_field {
    GMKIT_AGREEMENT_POINT = 1,
    GMKIT_AGREEMENT_CERTIFICATE = 2,
    GMKIT_AGREEMENT_USER_ID = 3,
    GMKIT_AGREEMENT_INITIATOR = 4,
    GMKIT_AGREEMENT_RESPONDER = 5,
    GMKIT_AGREEMENT_HID = 6
};

/* Returns three individual bytes: family, kind, inner version (0 if absent).
 * This is structural information only. No digest, signature or trust check. */
int32_t gmkit_v1_message_info(GMKIT_IN(der), GMKIT_OUT);
int32_t gmkit_v1_message_data(uint32_t family, GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_read_data(uint32_t family, GMKIT_IN(der), GMKIT_OUT);
/* For all verify methods, pass external_len=0 for attached content.
 * In detached mode external is the original content, possibly empty.
 * Success writes a single 01 byte. Read methods check attached content
 * before returning its bytes. A digest alone does not authenticate a sender. */
int32_t gmkit_v1_message_digest(uint32_t family, uint32_t detached, GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_digest_verify(uint32_t family, uint32_t detached,
    GMKIT_IN(der), GMKIT_IN(external), GMKIT_OUT);
int32_t gmkit_v1_message_read_digest(uint32_t family, GMKIT_IN(der), GMKIT_OUT);

/* Identifier helpers return DER. SM2 uses the issuer Name DER and a positive,
 * minimal unsigned big-endian serial (up to 20 DER integer value bytes,
 * including any sign padding). SM9 takes binary identityData
 * and validStart as ASCII GeneralizedTime YYYYMMDDhhmmssZ. */
int32_t gmkit_v1_message_sm2_identifier(GMKIT_IN(issuer), GMKIT_IN(serial), GMKIT_OUT);
int32_t gmkit_v1_message_sm2_cert_identifier(GMKIT_IN(certificate), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_identifier(GMKIT_IN(id), GMKIT_IN(valid_start), GMKIT_OUT);

/* Public KeyAgreementInfo fields only. Points have their raw point encodings.
 * The certificate and both SM9 identifiers are DER. hid is a single byte
 * (3 for the default). No session, peer authentication or key release here.
 * Fields 1,2,3 apply to SM2, and 1,4,5,6 to SM9. */
int32_t gmkit_v1_message_sm2_agreement(GMKIT_IN(point), GMKIT_IN(certificate),
    GMKIT_IN(id), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_agreement(uint32_t hid, GMKIT_IN(point),
    GMKIT_IN(initiator), GMKIT_IN(responder), GMKIT_OUT);
int32_t gmkit_v1_message_agreement_field(uint32_t family, uint32_t field, GMKIT_IN(der), GMKIT_OUT);

/* All identifier parameters are complete DER values. Verifiers provide their
 * expected signer identifier and trusted public key. No certificate/IRL trust
 * processing occurs. SM2 id is separate and retains the v1 empty-id default.
 * attrs=1 signs a DER SET with a messageDigest attribute. */
int32_t gmkit_v1_message_sm2_sign(uint32_t detached, uint32_t attrs,
    GMKIT_IN(sk), GMKIT_IN(id), GMKIT_IN(identifier), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_sm2_verify(uint32_t detached, GMKIT_IN(pk), GMKIT_IN(id),
    GMKIT_IN(identifier), GMKIT_IN(der), GMKIT_IN(external), GMKIT_OUT);
int32_t gmkit_v1_message_sm2_read_signed(GMKIT_IN(pk), GMKIT_IN(id),
    GMKIT_IN(identifier), GMKIT_IN(der), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_sign(uint32_t detached, uint32_t attrs,
    GMKIT_IN(pem), GMKIT_IN(password), GMKIT_IN(identifier), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_verify(uint32_t detached, GMKIT_IN(pem),
    GMKIT_IN(identifier), GMKIT_IN(der), GMKIT_IN(external), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_read_signed(GMKIT_IN(pem), GMKIT_IN(identifier),
    GMKIT_IN(der), GMKIT_OUT);

/* EncryptedData with no recipient metadata. CBC is SM4-CBC-PKCS7 and
 * requires independent authentication before decrypting. SM9 uses direct
 * SM9 XOR/SM3 with an externally supplied Identifier. */
int32_t gmkit_v1_message_encrypt_cbc(uint32_t family, GMKIT_IN(key), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_decrypt_cbc(uint32_t family, GMKIT_IN(key), GMKIT_IN(der), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_encrypt(GMKIT_IN(pem), GMKIT_IN(identifier), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_decrypt(GMKIT_IN(pem), GMKIT_IN(password),
    GMKIT_IN(identifier), GMKIT_IN(der), GMKIT_OUT);

/* Seal and sign_and_seal use one recipient. SM9 uses direct KEM (public C only).
 * Open and open_signed select the expected DER identifier from one or more
 * SM2 or SM9 IBE recipients. Direct SM9 KEM always requires one recipient.
 *
 * Choose the expected kind independently of the wire data. Open never falls
 * back to another kind. GMKIT_MSG_AUTH_ENVELOPED requires SM4-GCM, a 16-byte
 * tag and absent authAttrs. Seal generates a random 12-byte nonce and omits
 * unauthAttrs. Open accepts 12-16 byte nonces, ignores valid unauthAttrs and
 * verifies the tag before returning data.
 * GMKIT_MSG_ENVELOPED uses SM4-CBC-PKCS7 and requires independent
 * authentication before opening. */
int32_t gmkit_v1_message_sm2_seal(uint32_t kind, GMKIT_IN(pk),
    GMKIT_IN(identifier), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_sm2_open(uint32_t kind, GMKIT_IN(sk),
    GMKIT_IN(identifier), GMKIT_IN(der), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_seal(uint32_t kind, GMKIT_IN(pem),
    GMKIT_IN(identifier), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_open(uint32_t kind, GMKIT_IN(pem),
    GMKIT_IN(password), GMKIT_IN(identifier), GMKIT_IN(der), GMKIT_OUT);

/* SignedAndEnvelopedData requires one signer and uses the recipient rules
 * above. Content encryption uses SM4-CBC-PKCS7. SM2 uses v1.
 * SM9 requires the expected version (1 signs the plaintext, 2 signs
 * DER(recipientInfos) || DER(encryptedContentInfo)). Open returns verified
 * plaintext only. Provide independent, trusted signer and recipient IDs. */
int32_t gmkit_v1_message_sm2_sign_and_seal(uint32_t attrs, GMKIT_IN(sign_sk),
    GMKIT_IN(id), GMKIT_IN(signer), GMKIT_IN(enc_pk), GMKIT_IN(recipient), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_sm2_open_signed(GMKIT_IN(sign_pk), GMKIT_IN(id), GMKIT_IN(signer),
    GMKIT_IN(dec_sk), GMKIT_IN(recipient), GMKIT_IN(der), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_sign_and_seal(uint32_t version, uint32_t attrs,
    GMKIT_IN(sign_user_pem), GMKIT_IN(password), GMKIT_IN(signer),
    GMKIT_IN(enc_master_pem), GMKIT_IN(recipient), GMKIT_IN(data), GMKIT_OUT);
int32_t gmkit_v1_message_sm9_open_signed(uint32_t version,
    GMKIT_IN(sign_master_pem), GMKIT_IN(signer), GMKIT_IN(dec_user_pem),
    GMKIT_IN(password), GMKIT_IN(recipient), GMKIT_IN(der), GMKIT_OUT);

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
