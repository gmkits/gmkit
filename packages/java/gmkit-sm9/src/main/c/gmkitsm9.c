/*
 * GMKit SM9 原生桥接实现（同时导出平坦 C-ABI 供 JDK 22+ Project Panama FFM 调用，以及 JNI 符号供 JDK 8~21 调用）。
 *
 * 编译依赖：GmSSL v3.1.1（提供 <gmssl/sm9.h> 与共享库 gmssl）。
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdint.h>
#include <jni.h>
#include <gmssl/asn1.h>
#include <gmssl/oid.h>
#include <gmssl/pbkdf2.h>
#include <gmssl/pkcs8.h>
#include <gmssl/sm4.h>
#include <gmssl/sm9.h>
#include <gmssl/error.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#include <sys/stat.h>
#define GMKIT_SM9_API __declspec(dllexport)
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__GNUC__) || defined(__clang__)
#define GMKIT_SM9_API __attribute__((visibility("default")))
#else
#define GMKIT_SM9_API
#endif
#endif

/* 将 64 位整数句柄还原为对应类型的指针。 */
#define HANDLE_PTR(type, handle) ((type *)(intptr_t)(handle))
#define PTR_HANDLE(ptr)          ((int64_t)(intptr_t)(ptr))

/* ------------------------------------------------------------------ */
/* 内部安全内存与文件工具                                              */
/* ------------------------------------------------------------------ */

/* 敏感缓冲区释放或离开栈帧前清零，volatile 防止编译器删除写入。 */
static void secure_clear(void *value, size_t length)
{
	volatile unsigned char *cursor = (volatile unsigned char *)value;
	if (value == NULL) {
		return;
	}
	while (length-- > 0) {
		*cursor++ = 0;
	}
}

static void secure_free(void *value, size_t length)
{
	if (value != NULL) {
		secure_clear(value, length);
		free(value);
	}
}

/* 复制 UTF-8 字节并补 C 字符串终止符；空输入或嵌入 NUL 时拒绝，避免静默截断。 */
static char *copy_utf8_cstring(const uint8_t *bytes, int64_t byte_length, size_t *out_length)
{
	char *result;

	if (bytes == NULL || out_length == NULL || byte_length <= 0) {
		return NULL;
	}
	if (memchr(bytes, '\0', (size_t)byte_length) != NULL) {
		return NULL;
	}
	result = (char *)malloc((size_t)byte_length + 1);
	if (result == NULL) {
		return NULL;
	}
	memcpy(result, bytes, (size_t)byte_length);
	result[byte_length] = '\0';
	*out_length = (size_t)byte_length;
	return result;
}

static char *copy_jni_cstring(JNIEnv *env, jbyteArray value, size_t *length)
{
	jsize byte_length;
	char *result;

	if (value == NULL || length == NULL) {
		return NULL;
	}
	byte_length = (*env)->GetArrayLength(env, value);
	if (byte_length <= 0) {
		return NULL;
	}
	result = (char *)malloc((size_t)byte_length + 1);
	if (result == NULL) {
		return NULL;
	}
	(*env)->GetByteArrayRegion(env, value, 0, byte_length, (jbyte *)result);
	if ((*env)->ExceptionCheck(env) || memchr(result, '\0', (size_t)byte_length) != NULL) {
		secure_free(result, (size_t)byte_length);
		return NULL;
	}
	result[byte_length] = '\0';
	*length = (size_t)byte_length;
	return result;
}

static int close_output_file(FILE *fp, int ok)
{
	if (fclose(fp) != 0) {
		return 0;
	}
	return ok == 1 ? 1 : 0;
}

/* Java 侧统一传标准 UTF-8。Windows 用宽字符路径，POSIX 直接使用 UTF-8 路径。
 * private_write 非 0 时将导出私钥 PEM 的文件权限限制为当前用户读写（0600）。 */
static FILE *open_utf8_file(const uint8_t *path_bytes, int64_t path_len, const char *mode, int private_write)
{
	char *path;
	size_t path_length = 0;
	FILE *fp = NULL;

	path = copy_utf8_cstring(path_bytes, path_len, &path_length);
	if (path == NULL) {
		return NULL;
	}
#ifdef _WIN32
	{
		int wide_length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
		wchar_t *wide_path;
		const wchar_t *wide_mode = strcmp(mode, "wb") == 0 ? L"wb" : L"rb";
		if (wide_length > 0) {
			wide_path = (wchar_t *)calloc((size_t)wide_length, sizeof(wchar_t));
			if (wide_path != NULL
				&& MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
					wide_path, wide_length) == wide_length) {
				fp = _wfopen(wide_path, wide_mode);
				if (fp != NULL && private_write) {
					(void)_wchmod(wide_path, _S_IREAD | _S_IWRITE);
				}
			}
			free(wide_path);
		}
	}
#else
	if (private_write && strcmp(mode, "wb") == 0) {
		int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, S_IRUSR | S_IWUSR);
		if (fd >= 0) {
			(void)fchmod(fd, S_IRUSR | S_IWUSR);
			fp = fdopen(fd, "wb");
			if (fp == NULL) {
				close(fd);
			}
		}
	} else {
		fp = fopen(path, mode);
	}
#endif
	secure_free(path, path_length);
	return fp;
}

#define GMKIT_SM9_PBKDF2_MAX_ITER 1000000

static const uint8_t GMKIT_SM9_ORDER_BYTES[32] = {
	0xb6,0x40,0x00,0x00,0x02,0xa3,0xa6,0xf1,0xd6,0x03,0xab,0x4f,0xf5,0x8e,0xc7,0x44,
	0x49,0xf2,0x93,0x4b,0x18,0xea,0x8b,0xee,0xe5,0x6e,0xe1,0x9c,0xd6,0x9e,0xcf,0x25
};

/* BN256 扭曲线 E'(Fp2) 余因子大于 1，外部导入的 G2 点必须验证 [N]P == O。 */
static int twist_point_in_g2(const SM9_TWIST_POINT *P)
{
	sm9_bn_t order_bn;
	SM9_TWIST_POINT chk;
	if (P == NULL || sm9_twist_point_is_at_infinity(P) == 1) {
		return 0;
	}
	sm9_bn_from_bytes(order_bn, GMKIT_SM9_ORDER_BYTES);
	sm9_twist_point_mul(&chk, order_bn, P);
	return sm9_twist_point_is_at_infinity(&chk) == 1 ? 1 : 0;
}

/* 在调用上游 sm9_*_key_info_decrypt_from_pem 前预检 PBKDF2 迭代上限并回卷文件指针，防止超大 iter DoS。 */
static int check_encrypted_pem_pbkdf2_bound(FILE *fp, const char *pem_name)
{
	uint8_t encrypted[SM9_MAX_ENCED_PRIVATE_KEY_INFO_SIZE];
	const uint8_t *cp = encrypted;
	const uint8_t *salt, *iv, *ciphertext;
	size_t len = 0, saltlen = 0, ivlen = 0, ciphertextlen = 0;
	int iter = 0, keylen = 0, prf = 0, cipher = 0;

	if (pem_read(fp, pem_name, encrypted, &len, sizeof(encrypted)) != 1
		|| pkcs8_enced_private_key_info_from_der(&salt, &saltlen, &iter, &keylen, &prf,
			&cipher, &iv, &ivlen, &ciphertext, &ciphertextlen, &cp, &len) != 1
		|| len != 0 || iter <= 0 || iter > GMKIT_SM9_PBKDF2_MAX_ITER) {
		return 0;
	}
	return fseek(fp, 0L, SEEK_SET) == 0 ? 1 : 0;
}

/* 固定 GmSSL d655c06 的 sm9_key.c 要求 INTEGER 解码后恰好 32 字节，但 DER 会省略前导零。
 * 保留原 PEM/PBES2 格式和密码原语，仅在这里将合法主密钥标量左补零到 32 字节。
 * 上游加密主密钥解码失败时还会误返回 1，因此两种主密钥导入统一走此检查路径。 */
static int master_key_info_decrypt_from_pem(void *master, int sign, const char *pass, FILE *fp)
{
	uint8_t encrypted[SM9_MAX_ENCED_PRIVATE_KEY_INFO_SIZE];
	uint8_t info[SM9_MAX_PRIVATE_KEY_INFO_SIZE];
	uint8_t key[SM4_KEY_SIZE];
	uint8_t scalar[32] = {0};
	SM4_KEY sm4_key;
	const uint8_t *cp = encrypted;
	const uint8_t *salt, *iv, *ciphertext, *sequence, *private_key, *integer, *point;
	size_t len, saltlen, ivlen, ciphertextlen, infolen, seqlen, privatelen, integerlen, pointlen;
	int iter, keylen, prf, cipher, version, alg, params;
	int ret = -1;

	/* PRF 省略时保留上游以 SM3 派生的兼容行为，不将其解释为通用 PBKDF2 的 SHA-1 默认值。 */
	if (pem_read(fp, sign ? PEM_SM9_SIGN_MASTER_KEY : PEM_SM9_ENC_MASTER_KEY,
			encrypted, &len, sizeof(encrypted)) != 1
		|| pkcs8_enced_private_key_info_from_der(&salt, &saltlen, &iter, &keylen, &prf,
			&cipher, &iv, &ivlen, &ciphertext, &ciphertextlen, &cp, &len) != 1
		|| len != 0 || iter <= 0 || iter > GMKIT_SM9_PBKDF2_MAX_ITER
		|| (keylen != -1 && keylen != SM4_KEY_SIZE)
		|| (prf != -1 && prf != OID_hmac_sm3) || cipher != OID_sm4_cbc
		|| ivlen != SM4_BLOCK_SIZE || ciphertextlen == 0 || ciphertextlen % SM4_BLOCK_SIZE != 0
		|| ciphertextlen > sizeof(info)) {
		goto end;
	}
	if (pbkdf2_genkey(DIGEST_sm3(), pass, strlen(pass), salt, saltlen,
			(size_t)iter, sizeof(key), key) != 1) {
		goto end;
	}
	sm4_set_decrypt_key(&sm4_key, key);
	if (sm4_cbc_padding_decrypt(&sm4_key, iv, ciphertext, ciphertextlen, info, &infolen) != 1) {
		goto end;
	}
	cp = info;
	if (asn1_sequence_from_der(&sequence, &seqlen, &cp, &infolen) != 1 || infolen != 0
		|| asn1_int_from_der(&version, &sequence, &seqlen) != 1 || version != 0
		|| sm9_algor_from_der(&alg, &params, &sequence, &seqlen) != 1
		|| alg != OID_sm9 || params != (sign ? OID_sm9sign : OID_sm9encrypt)
		|| asn1_octet_string_from_der(&private_key, &privatelen, &sequence, &seqlen) != 1
		|| seqlen != 0 || privatelen > SM9_MAX_PRIVATE_KEY_SIZE
		|| asn1_sequence_from_der(&sequence, &seqlen, &private_key, &privatelen) != 1
		|| privatelen != 0
		|| asn1_integer_from_der(&integer, &integerlen, &sequence, &seqlen) != 1
		|| integerlen == 0 || integerlen > sizeof(scalar)
		|| (integerlen == 1 && integer[0] == 0)
		|| asn1_bit_octets_from_der(&point, &pointlen, &sequence, &seqlen) != 1
		|| seqlen != 0 || pointlen != (sign ? 129 : 65) || point[0] != 0x04) {
		goto end;
	}
	memcpy(scalar + sizeof(scalar) - integerlen, integer, integerlen);
	/* sm9_fn_from_bytes 只转换字节，不校验范围；零值已在上面拒绝，这里要求标量小于群阶。 */
	if (memcmp(scalar, GMKIT_SM9_ORDER_BYTES, sizeof(scalar)) >= 0) {
		goto end;
	}
	if (sign) {
		SM9_SIGN_MASTER_KEY *msk = (SM9_SIGN_MASTER_KEY *)master;
		SM9_TWIST_POINT expected_pub;
		if (sm9_fn_from_bytes(msk->ks, scalar) != 1
			|| sm9_twist_point_from_uncompressed_octets(&msk->Ppubs, point) != 1
			|| twist_point_in_g2(&msk->Ppubs) != 1) {
			goto end;
		}
		sm9_twist_point_mul_generator(&expected_pub, msk->ks);
		if (sm9_twist_point_equ(&expected_pub, &msk->Ppubs) != 1) {
			secure_clear(&expected_pub, sizeof(expected_pub));
			goto end;
		}
		secure_clear(&expected_pub, sizeof(expected_pub));
	} else {
		SM9_ENC_MASTER_KEY *msk = (SM9_ENC_MASTER_KEY *)master;
		SM9_POINT expected_pub;
		if (sm9_fn_from_bytes(msk->ke, scalar) != 1
			|| sm9_point_from_uncompressed_octets(&msk->Ppube, point) != 1) {
			goto end;
		}
		sm9_point_mul_generator(&expected_pub, msk->ke);
		if (sm9_point_equ(&expected_pub, &msk->Ppube) != 1) {
			secure_clear(&expected_pub, sizeof(expected_pub));
			goto end;
		}
		secure_clear(&expected_pub, sizeof(expected_pub));
	}
	ret = 1;
end:
	secure_clear(info, sizeof(info));
	secure_clear(key, sizeof(key));
	secure_clear(scalar, sizeof(scalar));
	secure_clear(&sm4_key, sizeof(sm4_key));
	if (ret != 1) {
		secure_clear(master, sign ? sizeof(SM9_SIGN_MASTER_KEY) : sizeof(SM9_ENC_MASTER_KEY));
	}
	return ret;
}

/* ================================================================== */
/* 平坦 C-ABI 导出接口（供 JDK 22+ Project Panama FFM 直接调用）       */
/* ================================================================== */

GMKIT_SM9_API int64_t gmkit_sm9_sign_master_key_generate(void)
{
	SM9_SIGN_MASTER_KEY *msk = (SM9_SIGN_MASTER_KEY *)calloc(1, sizeof(SM9_SIGN_MASTER_KEY));
	if (msk == NULL) {
		return 0;
	}
	if (sm9_sign_master_key_generate(msk) != 1) {
		secure_free(msk, sizeof(SM9_SIGN_MASTER_KEY));
		return 0;
	}
	return PTR_HANDLE(msk);
}

GMKIT_SM9_API void gmkit_sm9_sign_master_key_free(int64_t handle)
{
	SM9_SIGN_MASTER_KEY *msk = HANDLE_PTR(SM9_SIGN_MASTER_KEY, handle);
	secure_free(msk, sizeof(SM9_SIGN_MASTER_KEY));
}

GMKIT_SM9_API int32_t gmkit_sm9_sign_master_key_info_encrypt_to_pem(
		int64_t handle,
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_SIGN_MASTER_KEY *msk = HANDLE_PTR(SM9_SIGN_MASTER_KEY, handle);
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	if (msk == NULL) {
		return 0;
	}
	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "wb", 1);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	ret = sm9_sign_master_key_info_encrypt_to_pem(msk, pass, fp);
	secure_free(pass, pass_length);
	return close_output_file(fp, ret);
}

GMKIT_SM9_API int64_t gmkit_sm9_sign_master_key_info_decrypt_from_pem(
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_SIGN_MASTER_KEY *msk;
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	msk = (SM9_SIGN_MASTER_KEY *)calloc(1, sizeof(SM9_SIGN_MASTER_KEY));
	if (msk == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "rb", 0);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		secure_free(msk, sizeof(SM9_SIGN_MASTER_KEY));
		return 0;
	}
	ret = master_key_info_decrypt_from_pem(msk, 1, pass, fp);
	secure_free(pass, pass_length);
	fclose(fp);
	if (ret != 1) {
		secure_free(msk, sizeof(SM9_SIGN_MASTER_KEY));
		return 0;
	}
	return PTR_HANDLE(msk);
}

GMKIT_SM9_API int32_t gmkit_sm9_sign_master_public_key_to_pem(
		int64_t handle, const uint8_t *file_bytes, int64_t file_len)
{
	SM9_SIGN_MASTER_KEY *mpk = HANDLE_PTR(SM9_SIGN_MASTER_KEY, handle);
	FILE *fp;
	int ret;

	if (mpk == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "wb", 0);
	if (fp == NULL) {
		return 0;
	}
	ret = sm9_sign_master_public_key_to_pem(mpk, fp);
	return close_output_file(fp, ret);
}

GMKIT_SM9_API int64_t gmkit_sm9_sign_master_public_key_from_pem(
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_SIGN_MASTER_KEY *mpk;
	FILE *fp;
	int ret;

	mpk = (SM9_SIGN_MASTER_KEY *)calloc(1, sizeof(SM9_SIGN_MASTER_KEY));
	if (mpk == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "rb", 0);
	if (fp == NULL) {
		secure_free(mpk, sizeof(SM9_SIGN_MASTER_KEY));
		return 0;
	}
	ret = sm9_sign_master_public_key_from_pem(mpk, fp);
	fclose(fp);
	if (ret != 1 || twist_point_in_g2(&mpk->Ppubs) != 1) {
		secure_free(mpk, sizeof(SM9_SIGN_MASTER_KEY));
		return 0;
	}
	return PTR_HANDLE(mpk);
}

GMKIT_SM9_API int64_t gmkit_sm9_sign_master_key_extract_key(
		int64_t handle, const uint8_t *id_bytes, int64_t id_len)
{
	SM9_SIGN_MASTER_KEY *msk = HANDLE_PTR(SM9_SIGN_MASTER_KEY, handle);
	SM9_SIGN_KEY *key;

	if (msk == NULL || id_bytes == NULL || id_len <= 0) {
		return 0;
	}
	key = (SM9_SIGN_KEY *)calloc(1, sizeof(SM9_SIGN_KEY));
	if (key == NULL) {
		return 0;
	}
	if (sm9_sign_master_key_extract_key(msk, (const char *)id_bytes, (size_t)id_len, key) != 1) {
		secure_free(key, sizeof(SM9_SIGN_KEY));
		return 0;
	}
	return PTR_HANDLE(key);
}

GMKIT_SM9_API void gmkit_sm9_sign_key_free(int64_t handle)
{
	SM9_SIGN_KEY *key = HANDLE_PTR(SM9_SIGN_KEY, handle);
	secure_free(key, sizeof(SM9_SIGN_KEY));
}

GMKIT_SM9_API int32_t gmkit_sm9_sign_key_info_encrypt_to_pem(
		int64_t handle,
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_SIGN_KEY *key = HANDLE_PTR(SM9_SIGN_KEY, handle);
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	if (key == NULL) {
		return 0;
	}
	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "wb", 1);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	ret = sm9_sign_key_info_encrypt_to_pem(key, pass, fp);
	secure_free(pass, pass_length);
	return close_output_file(fp, ret);
}

GMKIT_SM9_API int64_t gmkit_sm9_sign_key_info_decrypt_from_pem(
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_SIGN_KEY *key;
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	key = (SM9_SIGN_KEY *)calloc(1, sizeof(SM9_SIGN_KEY));
	if (key == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "rb", 0);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		secure_free(key, sizeof(SM9_SIGN_KEY));
		return 0;
	}
	ret = check_encrypted_pem_pbkdf2_bound(fp, PEM_SM9_SIGN_PRIVATE_KEY) == 1
		? sm9_sign_key_info_decrypt_from_pem(key, pass, fp)
		: 0;
	secure_free(pass, pass_length);
	fclose(fp);
	if (ret != 1 || twist_point_in_g2(&key->Ppubs) != 1) {
		secure_free(key, sizeof(SM9_SIGN_KEY));
		return 0;
	}
	return PTR_HANDLE(key);
}

GMKIT_SM9_API int64_t gmkit_sm9_sign_ctx_new(void)
{
	SM9_SIGN_CTX *ctx = (SM9_SIGN_CTX *)calloc(1, sizeof(SM9_SIGN_CTX));
	return PTR_HANDLE(ctx);
}

GMKIT_SM9_API void gmkit_sm9_sign_ctx_free(int64_t handle)
{
	SM9_SIGN_CTX *ctx = HANDLE_PTR(SM9_SIGN_CTX, handle);
	secure_free(ctx, sizeof(SM9_SIGN_CTX));
}

GMKIT_SM9_API int32_t gmkit_sm9_sign_init(int64_t handle)
{
	SM9_SIGN_CTX *ctx = HANDLE_PTR(SM9_SIGN_CTX, handle);
	if (ctx == NULL) {
		return 0;
	}
	return sm9_sign_init(ctx) == 1 ? 1 : 0;
}

GMKIT_SM9_API int32_t gmkit_sm9_sign_update(int64_t handle, const uint8_t *data, int64_t data_len)
{
	SM9_SIGN_CTX *ctx = HANDLE_PTR(SM9_SIGN_CTX, handle);
	if (ctx == NULL || data_len < 0) {
		return 0;
	}
	if (data_len == 0) {
		return 1;
	}
	if (data == NULL) {
		return 0;
	}
	return sm9_sign_update(ctx, data, (size_t)data_len) == 1 ? 1 : 0;
}

GMKIT_SM9_API int32_t gmkit_sm9_sign_finish(
		int64_t ctx_handle, int64_t key_handle,
		uint8_t *sig_out, int64_t sig_cap, int32_t *sig_len_out)
{
	SM9_SIGN_CTX *ctx = HANDLE_PTR(SM9_SIGN_CTX, ctx_handle);
	SM9_SIGN_KEY *key = HANDLE_PTR(SM9_SIGN_KEY, key_handle);
	uint8_t sig[SM9_SIGNATURE_SIZE];
	size_t siglen = 0;

	if (ctx == NULL || key == NULL || sig_out == NULL || sig_len_out == NULL
		|| sig_cap < (int64_t)SM9_SIGNATURE_SIZE) {
		return 0;
	}
	if (sm9_sign_finish(ctx, key, sig, &siglen) != 1 || siglen > (size_t)sig_cap) {
		secure_clear(sig, sizeof(sig));
		return 0;
	}
	memcpy(sig_out, sig, siglen);
	*sig_len_out = (int32_t)siglen;
	secure_clear(sig, sizeof(sig));
	return 1;
}

GMKIT_SM9_API int32_t gmkit_sm9_verify_init(int64_t handle)
{
	SM9_SIGN_CTX *ctx = HANDLE_PTR(SM9_SIGN_CTX, handle);
	if (ctx == NULL) {
		return 0;
	}
	return sm9_verify_init(ctx) == 1 ? 1 : 0;
}

GMKIT_SM9_API int32_t gmkit_sm9_verify_update(int64_t handle, const uint8_t *data, int64_t data_len)
{
	SM9_SIGN_CTX *ctx = HANDLE_PTR(SM9_SIGN_CTX, handle);
	if (ctx == NULL || data_len < 0) {
		return 0;
	}
	if (data_len == 0) {
		return 1;
	}
	if (data == NULL) {
		return 0;
	}
	return sm9_verify_update(ctx, data, (size_t)data_len) == 1 ? 1 : 0;
}

GMKIT_SM9_API int32_t gmkit_sm9_verify_finish(
		int64_t ctx_handle,
		const uint8_t *sig_bytes, int64_t sig_len,
		int64_t mpk_handle,
		const uint8_t *id_bytes, int64_t id_len)
{
	SM9_SIGN_CTX *ctx = HANDLE_PTR(SM9_SIGN_CTX, ctx_handle);
	SM9_SIGN_MASTER_KEY *mpk = HANDLE_PTR(SM9_SIGN_MASTER_KEY, mpk_handle);

	if (ctx == NULL || mpk == NULL || sig_bytes == NULL || sig_len <= 0
		|| id_bytes == NULL || id_len <= 0) {
		return 0;
	}
	return sm9_verify_finish(ctx, sig_bytes, (size_t)sig_len,
		mpk, (const char *)id_bytes, (size_t)id_len) == 1 ? 1 : 0;
}

GMKIT_SM9_API int64_t gmkit_sm9_enc_master_key_generate(void)
{
	SM9_ENC_MASTER_KEY *msk = (SM9_ENC_MASTER_KEY *)calloc(1, sizeof(SM9_ENC_MASTER_KEY));
	if (msk == NULL) {
		return 0;
	}
	if (sm9_enc_master_key_generate(msk) != 1) {
		secure_free(msk, sizeof(SM9_ENC_MASTER_KEY));
		return 0;
	}
	return PTR_HANDLE(msk);
}

GMKIT_SM9_API void gmkit_sm9_enc_master_key_free(int64_t handle)
{
	SM9_ENC_MASTER_KEY *msk = HANDLE_PTR(SM9_ENC_MASTER_KEY, handle);
	secure_free(msk, sizeof(SM9_ENC_MASTER_KEY));
}

GMKIT_SM9_API int32_t gmkit_sm9_enc_master_key_info_encrypt_to_pem(
		int64_t handle,
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_ENC_MASTER_KEY *msk = HANDLE_PTR(SM9_ENC_MASTER_KEY, handle);
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	if (msk == NULL) {
		return 0;
	}
	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "wb", 1);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	ret = sm9_enc_master_key_info_encrypt_to_pem(msk, pass, fp);
	secure_free(pass, pass_length);
	return close_output_file(fp, ret);
}

GMKIT_SM9_API int64_t gmkit_sm9_enc_master_key_info_decrypt_from_pem(
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_ENC_MASTER_KEY *msk;
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	msk = (SM9_ENC_MASTER_KEY *)calloc(1, sizeof(SM9_ENC_MASTER_KEY));
	if (msk == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "rb", 0);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		secure_free(msk, sizeof(SM9_ENC_MASTER_KEY));
		return 0;
	}
	ret = master_key_info_decrypt_from_pem(msk, 0, pass, fp);
	secure_free(pass, pass_length);
	fclose(fp);
	if (ret != 1) {
		secure_free(msk, sizeof(SM9_ENC_MASTER_KEY));
		return 0;
	}
	return PTR_HANDLE(msk);
}

GMKIT_SM9_API int32_t gmkit_sm9_enc_master_public_key_to_pem(
		int64_t handle, const uint8_t *file_bytes, int64_t file_len)
{
	SM9_ENC_MASTER_KEY *mpk = HANDLE_PTR(SM9_ENC_MASTER_KEY, handle);
	FILE *fp;
	int ret;

	if (mpk == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "wb", 0);
	if (fp == NULL) {
		return 0;
	}
	ret = sm9_enc_master_public_key_to_pem(mpk, fp);
	return close_output_file(fp, ret);
}

GMKIT_SM9_API int64_t gmkit_sm9_enc_master_public_key_from_pem(
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_ENC_MASTER_KEY *mpk;
	FILE *fp;
	int ret;

	mpk = (SM9_ENC_MASTER_KEY *)calloc(1, sizeof(SM9_ENC_MASTER_KEY));
	if (mpk == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "rb", 0);
	if (fp == NULL) {
		secure_free(mpk, sizeof(SM9_ENC_MASTER_KEY));
		return 0;
	}
	ret = sm9_enc_master_public_key_from_pem(mpk, fp);
	fclose(fp);
	if (ret != 1) {
		secure_free(mpk, sizeof(SM9_ENC_MASTER_KEY));
		return 0;
	}
	return PTR_HANDLE(mpk);
}

GMKIT_SM9_API int64_t gmkit_sm9_enc_master_key_extract_key(
		int64_t handle, const uint8_t *id_bytes, int64_t id_len)
{
	SM9_ENC_MASTER_KEY *msk = HANDLE_PTR(SM9_ENC_MASTER_KEY, handle);
	SM9_ENC_KEY *key;

	if (msk == NULL || id_bytes == NULL || id_len <= 0) {
		return 0;
	}
	key = (SM9_ENC_KEY *)calloc(1, sizeof(SM9_ENC_KEY));
	if (key == NULL) {
		return 0;
	}
	if (sm9_enc_master_key_extract_key(msk, (const char *)id_bytes, (size_t)id_len, key) != 1) {
		secure_free(key, sizeof(SM9_ENC_KEY));
		return 0;
	}
	return PTR_HANDLE(key);
}

GMKIT_SM9_API void gmkit_sm9_enc_key_free(int64_t handle)
{
	SM9_ENC_KEY *key = HANDLE_PTR(SM9_ENC_KEY, handle);
	secure_free(key, sizeof(SM9_ENC_KEY));
}

GMKIT_SM9_API int32_t gmkit_sm9_enc_key_info_encrypt_to_pem(
		int64_t handle,
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_ENC_KEY *key = HANDLE_PTR(SM9_ENC_KEY, handle);
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	if (key == NULL) {
		return 0;
	}
	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "wb", 1);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	ret = sm9_enc_key_info_encrypt_to_pem(key, pass, fp);
	secure_free(pass, pass_length);
	return close_output_file(fp, ret);
}

GMKIT_SM9_API int64_t gmkit_sm9_enc_key_info_decrypt_from_pem(
		const uint8_t *pass_bytes, int64_t pass_len,
		const uint8_t *file_bytes, int64_t file_len)
{
	SM9_ENC_KEY *key;
	char *pass;
	size_t pass_length = 0;
	FILE *fp;
	int ret;

	pass = copy_utf8_cstring(pass_bytes, pass_len, &pass_length);
	if (pass == NULL) {
		return 0;
	}
	key = (SM9_ENC_KEY *)calloc(1, sizeof(SM9_ENC_KEY));
	if (key == NULL) {
		secure_free(pass, pass_length);
		return 0;
	}
	fp = open_utf8_file(file_bytes, file_len, "rb", 0);
	if (fp == NULL) {
		secure_free(pass, pass_length);
		secure_free(key, sizeof(SM9_ENC_KEY));
		return 0;
	}
	ret = check_encrypted_pem_pbkdf2_bound(fp, PEM_SM9_ENC_PRIVATE_KEY) == 1
		? sm9_enc_key_info_decrypt_from_pem(key, pass, fp)
		: 0;
	secure_free(pass, pass_length);
	fclose(fp);
	if (ret != 1 || twist_point_in_g2(&key->de) != 1) {
		secure_free(key, sizeof(SM9_ENC_KEY));
		return 0;
	}
	return PTR_HANDLE(key);
}

GMKIT_SM9_API int32_t gmkit_sm9_encrypt(
		int64_t mpk_handle,
		const uint8_t *id_bytes, int64_t id_len,
		const uint8_t *in_bytes, int64_t in_len,
		uint8_t *out_bytes, int64_t out_cap, int32_t *out_len)
{
	SM9_ENC_MASTER_KEY *mpk = HANDLE_PTR(SM9_ENC_MASTER_KEY, mpk_handle);
	uint8_t out[SM9_MAX_CIPHERTEXT_SIZE];
	size_t written = 0;

	if (mpk == NULL || id_bytes == NULL || id_len <= 0
		|| in_bytes == NULL || in_len <= 0 || in_len > SM9_MAX_PLAINTEXT_SIZE
		|| out_bytes == NULL || out_len == NULL || out_cap < SM9_MAX_CIPHERTEXT_SIZE) {
		return 0;
	}
	if (sm9_encrypt(mpk, (const char *)id_bytes, (size_t)id_len,
			in_bytes, (size_t)in_len, out, &written) != 1
		|| written > (size_t)out_cap) {
		secure_clear(out, sizeof(out));
		return 0;
	}
	memcpy(out_bytes, out, written);
	*out_len = (int32_t)written;
	secure_clear(out, sizeof(out));
	return 1;
}

GMKIT_SM9_API int32_t gmkit_sm9_decrypt(
		int64_t key_handle,
		const uint8_t *id_bytes, int64_t id_len,
		const uint8_t *in_bytes, int64_t in_len,
		uint8_t *out_bytes, int64_t out_cap, int32_t *out_len)
{
	SM9_ENC_KEY *key = HANDLE_PTR(SM9_ENC_KEY, key_handle);
	uint8_t out[SM9_MAX_PLAINTEXT_SIZE];
	size_t required = 0;
	size_t written = 0;
	int ret;

	if (key == NULL || id_bytes == NULL || id_len <= 0
		|| in_bytes == NULL || in_len <= 0 || in_len > SM9_MAX_CIPHERTEXT_SIZE
		|| out_bytes == NULL || out_len == NULL || out_cap < SM9_MAX_PLAINTEXT_SIZE) {
		return 0;
	}
	/* GmSSL 支持 out=NULL 查询 C2 长度；先验证容量再写固定栈缓冲区。 */
	ret = sm9_decrypt(key, (const char *)id_bytes, (size_t)id_len,
		in_bytes, (size_t)in_len, NULL, &required);
	if (ret == 1 && required > 0 && required <= sizeof(out) && required <= (size_t)out_cap) {
		ret = sm9_decrypt(key, (const char *)id_bytes, (size_t)id_len,
			in_bytes, (size_t)in_len, out, &written);
	} else {
		ret = 0;
	}
	if (ret != 1 || written != required) {
		secure_clear(out, sizeof(out));
		return 0;
	}
	memcpy(out_bytes, out, written);
	*out_len = (int32_t)written;
	secure_clear(out, sizeof(out));
	return 1;
}

/* ================================================================== */
/* JNI 桥接导出接口（供 JDK 8~21 调用，统一委托上方 C-ABI 实现）       */
/* ================================================================== */

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignMasterKeyGenerate(JNIEnv *env, jclass cls)
{
	(void)env;
	(void)cls;
	return (jlong)gmkit_sm9_sign_master_key_generate();
}

JNIEXPORT void JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignMasterKeyFree(JNIEnv *env, jclass cls, jlong handle)
{
	(void)env;
	(void)cls;
	gmkit_sm9_sign_master_key_free((int64_t)handle);
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignMasterKeyInfoEncryptToPem0(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int32_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_sign_master_key_info_encrypt_to_pem(
		(int64_t)handle, (const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jint)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignMasterKeyInfoDecryptFromPem0(JNIEnv *env, jclass cls,
		jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int64_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_sign_master_key_info_decrypt_from_pem(
		(const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jlong)ret;
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignMasterPublicKeyToPem0(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jfile)
{
	char *file;
	size_t file_len = 0;
	int32_t ret;
	(void)cls;

	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		return 0;
	}
	ret = gmkit_sm9_sign_master_public_key_to_pem(
		(int64_t)handle, (const uint8_t *)file, (int64_t)file_len);
	secure_free(file, file_len);
	return (jint)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignMasterPublicKeyFromPem0(JNIEnv *env, jclass cls,
		jbyteArray jfile)
{
	char *file;
	size_t file_len = 0;
	int64_t ret;
	(void)cls;

	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		return 0;
	}
	ret = gmkit_sm9_sign_master_public_key_from_pem((const uint8_t *)file, (int64_t)file_len);
	secure_free(file, file_len);
	return (jlong)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignMasterKeyExtractKey(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jid)
{
	jbyte *id;
	jsize idlen;
	int64_t ret;
	(void)cls;

	if (jid == NULL) {
		return 0;
	}
	idlen = (*env)->GetArrayLength(env, jid);
	if (idlen <= 0) {
		return 0;
	}
	id = (*env)->GetByteArrayElements(env, jid, NULL);
	if (id == NULL) {
		return 0;
	}
	ret = gmkit_sm9_sign_master_key_extract_key((int64_t)handle, (const uint8_t *)id, (int64_t)idlen);
	(*env)->ReleaseByteArrayElements(env, jid, id, JNI_ABORT);
	return (jlong)ret;
}

JNIEXPORT void JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignKeyFree(JNIEnv *env, jclass cls, jlong handle)
{
	(void)env;
	(void)cls;
	gmkit_sm9_sign_key_free((int64_t)handle);
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignKeyInfoEncryptToPem0(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int32_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_sign_key_info_encrypt_to_pem(
		(int64_t)handle, (const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jint)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignKeyInfoDecryptFromPem0(JNIEnv *env, jclass cls,
		jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int64_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_sign_key_info_decrypt_from_pem(
		(const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jlong)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignCtxNew(JNIEnv *env, jclass cls)
{
	(void)env;
	(void)cls;
	return (jlong)gmkit_sm9_sign_ctx_new();
}

JNIEXPORT void JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignCtxFree(JNIEnv *env, jclass cls, jlong handle)
{
	(void)env;
	(void)cls;
	gmkit_sm9_sign_ctx_free((int64_t)handle);
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignInit(JNIEnv *env, jclass cls, jlong handle)
{
	(void)env;
	(void)cls;
	return (jint)gmkit_sm9_sign_init((int64_t)handle);
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignUpdate(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jdata, jint offset, jint length)
{
	jbyte *data;
	jsize data_len;
	int32_t ret;
	(void)cls;

	if (jdata == NULL || length < 0 || offset < 0) {
		return 0;
	}
	data_len = (*env)->GetArrayLength(env, jdata);
	if (offset > data_len || length > data_len - offset) {
		return 0;
	}
	if (length == 0) {
		return (jint)gmkit_sm9_sign_update((int64_t)handle, NULL, 0);
	}
	data = (*env)->GetByteArrayElements(env, jdata, NULL);
	if (data == NULL) {
		return 0;
	}
	ret = gmkit_sm9_sign_update((int64_t)handle, (const uint8_t *)(data + offset), (int64_t)length);
	(*env)->ReleaseByteArrayElements(env, jdata, data, JNI_ABORT);
	return (jint)ret;
}

JNIEXPORT jbyteArray JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9SignFinish(JNIEnv *env, jclass cls,
		jlong ctxHandle, jlong keyHandle)
{
	uint8_t sig[SM9_SIGNATURE_SIZE];
	int32_t siglen = 0;
	jbyteArray result;
	(void)cls;

	if (gmkit_sm9_sign_finish((int64_t)ctxHandle, (int64_t)keyHandle,
			sig, (int64_t)sizeof(sig), &siglen) != 1 || siglen <= 0) {
		secure_clear(sig, sizeof(sig));
		return NULL;
	}
	result = (*env)->NewByteArray(env, (jsize)siglen);
	if (result == NULL) {
		secure_clear(sig, sizeof(sig));
		return NULL;
	}
	(*env)->SetByteArrayRegion(env, result, 0, (jsize)siglen, (const jbyte *)sig);
	secure_clear(sig, sizeof(sig));
	return result;
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9VerifyInit(JNIEnv *env, jclass cls, jlong handle)
{
	(void)env;
	(void)cls;
	return (jint)gmkit_sm9_verify_init((int64_t)handle);
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9VerifyUpdate(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jdata, jint offset, jint length)
{
	jbyte *data;
	jsize data_len;
	int32_t ret;
	(void)cls;

	if (jdata == NULL || length < 0 || offset < 0) {
		return 0;
	}
	data_len = (*env)->GetArrayLength(env, jdata);
	if (offset > data_len || length > data_len - offset) {
		return 0;
	}
	if (length == 0) {
		return (jint)gmkit_sm9_verify_update((int64_t)handle, NULL, 0);
	}
	data = (*env)->GetByteArrayElements(env, jdata, NULL);
	if (data == NULL) {
		return 0;
	}
	ret = gmkit_sm9_verify_update((int64_t)handle, (const uint8_t *)(data + offset), (int64_t)length);
	(*env)->ReleaseByteArrayElements(env, jdata, data, JNI_ABORT);
	return (jint)ret;
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9VerifyFinish(JNIEnv *env, jclass cls,
		jlong ctxHandle, jbyteArray jsig, jlong mpkHandle, jbyteArray jid)
{
	jbyte *sig;
	jsize siglen;
	jbyte *id;
	jsize idlen;
	int32_t ret;
	(void)cls;

	if (jsig == NULL || jid == NULL) {
		return 0;
	}
	siglen = (*env)->GetArrayLength(env, jsig);
	idlen = (*env)->GetArrayLength(env, jid);
	if (siglen <= 0 || idlen <= 0) {
		return 0;
	}
	sig = (*env)->GetByteArrayElements(env, jsig, NULL);
	if (sig == NULL) {
		return 0;
	}
	id = (*env)->GetByteArrayElements(env, jid, NULL);
	if (id == NULL) {
		(*env)->ReleaseByteArrayElements(env, jsig, sig, JNI_ABORT);
		return 0;
	}
	ret = gmkit_sm9_verify_finish((int64_t)ctxHandle,
		(const uint8_t *)sig, (int64_t)siglen,
		(int64_t)mpkHandle,
		(const uint8_t *)id, (int64_t)idlen);
	(*env)->ReleaseByteArrayElements(env, jid, id, JNI_ABORT);
	(*env)->ReleaseByteArrayElements(env, jsig, sig, JNI_ABORT);
	return (jint)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncMasterKeyGenerate(JNIEnv *env, jclass cls)
{
	(void)env;
	(void)cls;
	return (jlong)gmkit_sm9_enc_master_key_generate();
}

JNIEXPORT void JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncMasterKeyFree(JNIEnv *env, jclass cls, jlong handle)
{
	(void)env;
	(void)cls;
	gmkit_sm9_enc_master_key_free((int64_t)handle);
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncMasterKeyInfoEncryptToPem0(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int32_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_enc_master_key_info_encrypt_to_pem(
		(int64_t)handle, (const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jint)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncMasterKeyInfoDecryptFromPem0(JNIEnv *env, jclass cls,
		jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int64_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_enc_master_key_info_decrypt_from_pem(
		(const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jlong)ret;
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncMasterPublicKeyToPem0(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jfile)
{
	char *file;
	size_t file_len = 0;
	int32_t ret;
	(void)cls;

	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		return 0;
	}
	ret = gmkit_sm9_enc_master_public_key_to_pem(
		(int64_t)handle, (const uint8_t *)file, (int64_t)file_len);
	secure_free(file, file_len);
	return (jint)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncMasterPublicKeyFromPem0(JNIEnv *env, jclass cls,
		jbyteArray jfile)
{
	char *file;
	size_t file_len = 0;
	int64_t ret;
	(void)cls;

	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		return 0;
	}
	ret = gmkit_sm9_enc_master_public_key_from_pem((const uint8_t *)file, (int64_t)file_len);
	secure_free(file, file_len);
	return (jlong)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncMasterKeyExtractKey(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jid)
{
	jbyte *id;
	jsize idlen;
	int64_t ret;
	(void)cls;

	if (jid == NULL) {
		return 0;
	}
	idlen = (*env)->GetArrayLength(env, jid);
	if (idlen <= 0) {
		return 0;
	}
	id = (*env)->GetByteArrayElements(env, jid, NULL);
	if (id == NULL) {
		return 0;
	}
	ret = gmkit_sm9_enc_master_key_extract_key((int64_t)handle, (const uint8_t *)id, (int64_t)idlen);
	(*env)->ReleaseByteArrayElements(env, jid, id, JNI_ABORT);
	return (jlong)ret;
}

JNIEXPORT void JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncKeyFree(JNIEnv *env, jclass cls, jlong handle)
{
	(void)env;
	(void)cls;
	gmkit_sm9_enc_key_free((int64_t)handle);
}

JNIEXPORT jint JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncKeyInfoEncryptToPem0(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int32_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_enc_key_info_encrypt_to_pem(
		(int64_t)handle, (const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jint)ret;
}

JNIEXPORT jlong JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9EncKeyInfoDecryptFromPem0(JNIEnv *env, jclass cls,
		jbyteArray jpass, jbyteArray jfile)
{
	char *pass;
	char *file;
	size_t pass_len = 0;
	size_t file_len = 0;
	int64_t ret;
	(void)cls;

	pass = copy_jni_cstring(env, jpass, &pass_len);
	if (pass == NULL) {
		return 0;
	}
	file = copy_jni_cstring(env, jfile, &file_len);
	if (file == NULL) {
		secure_free(pass, pass_len);
		return 0;
	}
	ret = gmkit_sm9_enc_key_info_decrypt_from_pem(
		(const uint8_t *)pass, (int64_t)pass_len,
		(const uint8_t *)file, (int64_t)file_len);
	secure_free(pass, pass_len);
	secure_free(file, file_len);
	return (jlong)ret;
}

JNIEXPORT jbyteArray JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9Encrypt(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jid, jbyteArray jin)
{
	jbyte *id;
	jsize idlen;
	jsize inlen;
	uint8_t out[SM9_MAX_CIPHERTEXT_SIZE];
	int32_t outlen = 0;
	int32_t ret;
	jbyteArray result;
	(void)cls;

	if (jid == NULL || jin == NULL) {
		return NULL;
	}
	inlen = (*env)->GetArrayLength(env, jin);
	idlen = (*env)->GetArrayLength(env, jid);
	if (inlen <= 0 || inlen > SM9_MAX_PLAINTEXT_SIZE || idlen <= 0) {
		return NULL;
	}
	{
		uint8_t in_buf[SM9_MAX_PLAINTEXT_SIZE];
		(*env)->GetByteArrayRegion(env, jin, 0, inlen, (jbyte *)in_buf);
		if ((*env)->ExceptionCheck(env)) {
			secure_clear(in_buf, sizeof(in_buf));
			return NULL;
		}
		id = (*env)->GetByteArrayElements(env, jid, NULL);
		if (id == NULL) {
			secure_clear(in_buf, sizeof(in_buf));
			return NULL;
		}
		ret = gmkit_sm9_encrypt((int64_t)handle,
			(const uint8_t *)id, (int64_t)idlen,
			in_buf, (int64_t)inlen,
			out, (int64_t)sizeof(out), &outlen);
		(*env)->ReleaseByteArrayElements(env, jid, id, JNI_ABORT);
		secure_clear(in_buf, sizeof(in_buf));
	}
	if (ret != 1 || outlen <= 0) {
		secure_clear(out, sizeof(out));
		return NULL;
	}
	result = (*env)->NewByteArray(env, (jsize)outlen);
	if (result == NULL) {
		secure_clear(out, sizeof(out));
		return NULL;
	}
	(*env)->SetByteArrayRegion(env, result, 0, (jsize)outlen, (const jbyte *)out);
	secure_clear(out, sizeof(out));
	return result;
}

JNIEXPORT jbyteArray JNICALL
Java_cn_gmkit_sm9_SM9NativeBridge_sm9Decrypt(JNIEnv *env, jclass cls,
		jlong handle, jbyteArray jid, jbyteArray jin)
{
	jbyte *id;
	jsize idlen;
	jbyte *in;
	jsize inlen;
	uint8_t out[SM9_MAX_PLAINTEXT_SIZE];
	int32_t outlen = 0;
	int32_t ret;
	jbyteArray result;
	(void)cls;

	if (jid == NULL || jin == NULL) {
		return NULL;
	}
	inlen = (*env)->GetArrayLength(env, jin);
	idlen = (*env)->GetArrayLength(env, jid);
	if (inlen <= 0 || inlen > SM9_MAX_CIPHERTEXT_SIZE || idlen <= 0) {
		return NULL;
	}
	in = (*env)->GetByteArrayElements(env, jin, NULL);
	if (in == NULL) {
		return NULL;
	}
	id = (*env)->GetByteArrayElements(env, jid, NULL);
	if (id == NULL) {
		(*env)->ReleaseByteArrayElements(env, jin, in, JNI_ABORT);
		return NULL;
	}
	ret = gmkit_sm9_decrypt((int64_t)handle,
		(const uint8_t *)id, (int64_t)idlen,
		(const uint8_t *)in, (int64_t)inlen,
		out, (int64_t)sizeof(out), &outlen);
	(*env)->ReleaseByteArrayElements(env, jid, id, JNI_ABORT);
	(*env)->ReleaseByteArrayElements(env, jin, in, JNI_ABORT);
	if (ret != 1 || outlen <= 0) {
		secure_clear(out, sizeof(out));
		return NULL;
	}
	result = (*env)->NewByteArray(env, (jsize)outlen);
	if (result == NULL) {
		secure_clear(out, sizeof(out));
		return NULL;
	}
	(*env)->SetByteArrayRegion(env, result, 0, (jsize)outlen, (const jbyte *)out);
	secure_clear(out, sizeof(out));
	return result;
}
