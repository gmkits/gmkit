package cn.gmkit.aead;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * XChaCha20-Poly1305 扩展 Nonce 认证加密工具类（256 位密钥 + 192 位随机安全 Nonce + 128 位认证标签）。
 * <p>
 * 24 字节 Nonce 空间支持高并发无状态服务直接随机生成 Nonce 而无碰撞隐患。
 */
public final class XChaCha20Poly1305 {

    /** XChaCha20-Poly1305 密钥字节数（256 位）。 */
    public static final int KEY_LENGTH = 32;

    /** XChaCha20-Poly1305 扩展 Nonce 字节数（192 位）。 */
    public static final int NONCE_LENGTH = 24;

    /** Poly1305 认证标签字节数（128 位）。 */
    public static final int TAG_LENGTH = 16;

    private XChaCha20Poly1305() {
    }

    /**
     * 生成 32 字节 XChaCha20-Poly1305 随机密钥。
     *
     * @return 32 字节随机密钥
     */
    public static byte[] generateKey() {
        byte[] key = new byte[KEY_LENGTH];
        GmSecurityContexts.defaults().secureRandom().nextBytes(key);
        return key;
    }

    /**
     * 生成 24 字节 XChaCha20-Poly1305 扩展随机 Nonce。
     *
     * @return 24 字节随机 Nonce
     */
    public static byte[] generateNonce() {
        byte[] nonce = new byte[NONCE_LENGTH];
        GmSecurityContexts.defaults().secureRandom().nextBytes(nonce);
        return nonce;
    }

    /**
     * 使用 XChaCha20-Poly1305 加密并返回合并格式 {@code ciphertext || tag(16B)}（无附加认证数据）。
     *
     * @param key       32 字节密钥
     * @param nonce     24 字节 Nonce
     * @param plaintext 待加密明文字节
     * @return 合并密文字节数组
     * @throws GmkitException 参数为空或长度非法时抛出
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext) {
        return seal(key, nonce, plaintext, null);
    }

    /**
     * 使用 XChaCha20-Poly1305 加密并返回合并格式 {@code ciphertext || tag(16B)}。
     *
     * @param key       32 字节密钥
     * @param nonce     24 字节 Nonce
     * @param plaintext 待加密明文字节
     * @param aad       可选附加认证数据
     * @return 合并密文字节数组
     * @throws GmkitException 参数为空或长度非法时抛出
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        Bytes.requireLength(key, KEY_LENGTH, "XChaCha20-Poly1305 key");
        Bytes.requireLength(nonce, NONCE_LENGTH, "XChaCha20-Poly1305 nonce");
        Bytes.requireNonNull(plaintext, "XChaCha20-Poly1305 plaintext");
        return process(true, key, nonce, plaintext, aad);
    }

    /**
     * 验证并解密 XChaCha20-Poly1305 合并密文 {@code ciphertext || tag(16B)}（无附加认证数据）。
     *
     * @param key    32 字节密钥
     * @param nonce  24 字节 Nonce
     * @param sealed 合并密文字节
     * @return 解密后的原始明文字节
     * @throws GmkitException 参数非法或认证标签校验失败时抛出
     */
    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed) {
        return open(key, nonce, sealed, null);
    }

    /**
     * 验证并解密 XChaCha20-Poly1305 合并密文 {@code ciphertext || tag(16B)}。
     *
     * @param key    32 字节密钥
     * @param nonce  24 字节 Nonce
     * @param sealed 合并密文字节
     * @param aad    可选附加认证数据
     * @return 解密后的原始明文字节
     * @throws GmkitException 参数非法或认证标签校验失败时抛出
     */
    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed, byte[] aad) {
        Bytes.requireLength(key, KEY_LENGTH, "XChaCha20-Poly1305 key");
        Bytes.requireLength(nonce, NONCE_LENGTH, "XChaCha20-Poly1305 nonce");
        Bytes.requireNonNull(sealed, "XChaCha20-Poly1305 sealed payload");
        if (sealed.length < TAG_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "XChaCha20-Poly1305 密文长度不足 16 字节标签长度",
                "Invalid XChaCha20-Poly1305 sealed payload: shorter than 16-byte tag"));
        }
        return process(false, key, nonce, sealed, aad);
    }

    /**
     * 使用 XChaCha20-Poly1305 执行分离式加密。
     *
     * @param key       32 字节密钥
     * @param nonce     24 字节 Nonce
     * @param plaintext 待加密明文字节
     * @param aad       可选附加认证数据
     * @return 分离式 {@link AeadResult}
     * @throws GmkitException 参数非法时抛出
     */
    public static AeadResult encrypt(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        byte[] combined = seal(key, nonce, plaintext, aad);
        int ctLen = combined.length - TAG_LENGTH;
        return new AeadResult(
            Bytes.copyOfRange(combined, 0, ctLen),
            Bytes.copyOfRange(combined, ctLen, combined.length));
    }

    /**
     * 验证分离标签并解密 XChaCha20-Poly1305 密文。
     *
     * @param key        32 字节密钥
     * @param nonce      24 字节 Nonce
     * @param ciphertext 不含标签的密文字节
     * @param tag        16 字节认证标签
     * @param aad        可选附加认证数据
     * @return 解密后的原始明文字节
     * @throws GmkitException 参数非法或认证失败时抛出
     */
    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] tag, byte[] aad) {
        Bytes.requireNonNull(ciphertext, "XChaCha20-Poly1305 ciphertext");
        Bytes.requireLength(tag, TAG_LENGTH, "XChaCha20-Poly1305 tag");
        return open(key, nonce, Bytes.concat(ciphertext, tag), aad);
    }

    private static byte[] process(boolean forEncryption, byte[] key, byte[] nonce, byte[] input, byte[] aad) {
        try {
            org.bouncycastle.crypto.modes.XChaCha20Poly1305 cipher = new org.bouncycastle.crypto.modes.XChaCha20Poly1305();
            byte[] cleanAad = (aad != null && aad.length > 0) ? aad : null;
            cipher.init(forEncryption, new AEADParameters(new KeyParameter(key), TAG_LENGTH * 8, nonce, cleanAad));
            byte[] out = new byte[cipher.getOutputSize(input.length)];
            int len = cipher.processBytes(input, 0, input.length, out, 0);
            len += cipher.doFinal(out, len);
            return len == out.length ? out : Bytes.copyOfRange(out, 0, len);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                "XChaCha20-Poly1305 认证标签校验失败",
                "XChaCha20-Poly1305 authentication failed"), ex);
        }
    }
}
