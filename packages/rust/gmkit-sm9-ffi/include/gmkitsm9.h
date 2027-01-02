/* GMKit SM9 C interface. The Java 22 FFM descriptors match these prototypes.
 *
 * All byte lengths and capacities are signed byte counts. The caller supplies
 * live, suitably aligned storage for this call only. Every output, including its
 * length slot, must be disjoint from the inputs and from other outputs.
 * Text fields use UTF-8, without a trailing NUL. Only identities may embed NUL.
 *
 * An int64_t result is a positive typed handle, or zero on failure. Release
 * each handle with its matching free function. A concurrent call that acquired
 * it before close can complete. Closing a stale or zero handle does nothing.
 * An int32_t status is 1 for success and 0 for failure (including failed verify).
 * Callers must not consume output on failure.
 *
 * v1: non-empty inputs except update, which permits (NULL, 0) in the correct
 * active mode. Reset with init before reuse after a finish. Input lengths must
 * fit INT32_MAX. File PEM is limited to 16384 bytes. Always provide the full
 * v1 output capacity, even for short messages. Output sizes here are int32_t.
 */
#ifndef GMKIT_SM9_H
#define GMKIT_SM9_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GMKIT_SM9_SIGNATURE_SIZE 104
#define GMKIT_SM9_MAX_PLAINTEXT_SIZE 255
#define GMKIT_SM9_MAX_CIPHERTEXT_SIZE 367

int64_t gmkit_sm9_sign_master_key_generate(void);
void gmkit_sm9_sign_master_key_free(int64_t handle);
int32_t gmkit_sm9_sign_master_key_info_encrypt_to_pem(
    int64_t handle,
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_sign_master_key_info_decrypt_from_pem(
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int32_t gmkit_sm9_sign_master_public_key_to_pem(
    int64_t handle, const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_sign_master_public_key_from_pem(
    const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_sign_master_key_extract_key(
    int64_t handle, const uint8_t *id_bytes, int64_t id_len);
void gmkit_sm9_sign_key_free(int64_t handle);
int32_t gmkit_sm9_sign_key_info_encrypt_to_pem(
    int64_t handle,
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_sign_key_info_decrypt_from_pem(
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_sign_ctx_new(void);
void gmkit_sm9_sign_ctx_free(int64_t handle);
int32_t gmkit_sm9_sign_init(int64_t handle);
int32_t gmkit_sm9_sign_update(int64_t handle, const uint8_t *data, int64_t data_len);
int32_t gmkit_sm9_sign_finish(
    int64_t ctx_handle, int64_t key_handle,
    uint8_t *sig_out, int64_t sig_cap, int32_t *sig_len_out);
int32_t gmkit_sm9_verify_init(int64_t handle);
int32_t gmkit_sm9_verify_update(int64_t handle, const uint8_t *data, int64_t data_len);
int32_t gmkit_sm9_verify_finish(
    int64_t ctx_handle,
    const uint8_t *sig_bytes, int64_t sig_len,
    int64_t mpk_handle,
    const uint8_t *id_bytes, int64_t id_len);
int64_t gmkit_sm9_enc_master_key_generate(void);
void gmkit_sm9_enc_master_key_free(int64_t handle);
int32_t gmkit_sm9_enc_master_key_info_encrypt_to_pem(
    int64_t handle,
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_enc_master_key_info_decrypt_from_pem(
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int32_t gmkit_sm9_enc_master_public_key_to_pem(
    int64_t handle, const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_enc_master_public_key_from_pem(
    const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_enc_master_key_extract_key(
    int64_t handle, const uint8_t *id_bytes, int64_t id_len);
void gmkit_sm9_enc_key_free(int64_t handle);
int32_t gmkit_sm9_enc_key_info_encrypt_to_pem(
    int64_t handle,
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int64_t gmkit_sm9_enc_key_info_decrypt_from_pem(
    const uint8_t *pass_bytes, int64_t pass_len,
    const uint8_t *file_bytes, int64_t file_len);
int32_t gmkit_sm9_encrypt(
    int64_t mpk_handle,
    const uint8_t *id_bytes, int64_t id_len,
    const uint8_t *in_bytes, int64_t in_len,
    uint8_t *out_bytes, int64_t out_cap, int32_t *out_len);
int32_t gmkit_sm9_decrypt(
    int64_t key_handle,
    const uint8_t *id_bytes, int64_t id_len,
    const uint8_t *in_bytes, int64_t in_len,
    uint8_t *out_bytes, int64_t out_cap, int32_t *out_len);

/* v2: unused inputs have length zero and can be NULL. A call with out=NULL
 * and an aligned out_len queries a safe upper bound without consuming state.
 * A failed call writes zero only to a valid, disjoint out_len and no data to out.
 * An overlapping out_len is rejected without modifying caller memory. Only use
 * the actual byte count on success. Clear output buffers holding secrets.
 *
 * open 1..6: import a=pass, b=PEM, handle=flags=0. call 1..6: export
 * a=pass, b=empty, flags=0 or 256 for compressed public keys. Kinds:
 * 1/2/3 signing master private/public/user, 4/5/6 encryption equivalents.
 * Use empty pass for public keys and the matching v1 free for all keys.
 *
 * call 10/11: encrypt/decrypt a=id, b=data. Scheme flags: 0 XOR, 1 ECB,
 * 2 CBC zero IV, 3 CBC prefixed IV. XOR permits 16 legacy or 32 dual read.
 * Add 256 for compressed encryption. Decryption accepts either point form.
 * call 12/13: KEM a=id, b=empty/raw C. flags=key length (1..1024), plus
 * 65536 for compressed encapsulation. Outputs are raw C || key and key.
 *
 * call 14: finish a streaming signature with a compressed point (72 bytes).
 * handle=signing context, a=8-byte big-endian signing key handle, b=empty,
 * flags=0. Use the v1 init/update/free functions for this context. Only
 * a real finish consumes the message. Size probes are repeatable.
 *
 * call 15/16: check an imported signing (15) or encryption (16) user key
 * against its embedded public master and a non-empty raw identity in a.
 * b=empty, flags=0. A successful call returns one byte (1 match, 0 mismatch).
 * An unsupported operation or invalid handle is an error, never a match.
 *
 * open 20: KEX a=self id, b=peer id. flags=key length (1..1024) plus
 * 65536 for compressed R, 131072 for responder, 262144 for confirmation.
 * Release this session with close. All KEX call flags must be zero.
 * call 21: a=b=empty, returns R. call 22: a=peer R, b=empty, returns key
 * without confirmation. With confirmation, responder 22 returns S1 and
 * initiator 22 takes b=S1 and returns key || S2. Responder 23 takes a=S2,
 * b=empty and returns key. S1/S2 are 32 bytes. All non-query 22/23
 * failures are terminal, including bad arguments or insufficient capacity.
 * A failed size query or public-point read does not consume a session.
 * Raw points are 65 bytes uncompressed or 33 bytes compressed.
 */
int32_t gmkit_sm9_abi_version(void);
int64_t gmkit_sm9_open(int32_t op, int64_t handle, int32_t flags,
    const uint8_t *a, int64_t alen, const uint8_t *b, int64_t blen);
int32_t gmkit_sm9_call(int32_t op, int64_t handle, int32_t flags,
    const uint8_t *a, int64_t alen, const uint8_t *b, int64_t blen,
    uint8_t *out, int64_t cap, int64_t *out_len);
void gmkit_sm9_close(int64_t session);

#ifdef __cplusplus
}
#endif
#endif
