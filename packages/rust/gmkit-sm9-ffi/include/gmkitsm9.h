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

#ifdef __cplusplus
}
#endif
#endif
