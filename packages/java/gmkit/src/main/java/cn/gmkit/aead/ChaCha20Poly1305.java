package cn.gmkit.aead;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;

/**
 * RFC 8439 ChaCha20-Poly1305 认证加密工具类（256 位密钥 + 96 位 Nonce + 128 位认证标签）。
 * <p>
 * 通过 Multi-Release JAR 在 JDK 11+ 优先委托 JVM 原生 {@code ChaCha20-Poly1305} {@link javax.crypto.Cipher}（JEP 329），
 * 在 Java 8 或受限 JCA 环境下自动回退至 BouncyCastle 实现。
 */
public final class ChaCha20Poly1305 {

    /** ChaCha20-Poly1305 密钥字节数（256 位）。 */
    public static final int KEY_LENGTH = 32;

    /** ChaCha20-Poly1305 标准 Nonce 字节数（96 位）。 */
    public static final int NONCE_LENGTH = 12;

    /** Poly1305 认证标签字节数（128 位）。 */
    public static final int TAG_LENGTH = 16;

    private ChaCha20Poly1305() {
    }

    /**
     * 生成 32 字节 ChaCha20-Poly1305 随机密钥。
     *
     * @return 32 字节随机密钥
     */
    public static byte[] generateKey() {
        byte[] key = new byte[KEY_LENGTH];
        GmSecurityContexts.defaults().secureRandom().nextBytes(key);
        return key;
    }

    /**
     * 生成 12 字节 ChaCha20-Poly1305 随机 Nonce。
     *
     * @return 12 字节随机 Nonce
     */
    public static byte[] generateNonce() {
        byte[] nonce = new byte[NONCE_LENGTH];
        GmSecurityContexts.defaults().secureRandom().nextBytes(nonce);
        return nonce;
    }

    /**
     * 使用 ChaCha20-Poly1305 加密并返回合并格式 {@code ciphertext || tag(16B)}（无附加认证数据）。
     *
     * @param key       32 字节密钥
     * @param nonce     12 字节不重复 Nonce
     * @param plaintext 待加密明文字节（允许为空数组）
     * @return 合并密文字节数组
     * @throws GmkitException 必填参数为 {@code null} 或密钥/Nonce 长度非法时抛出
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext) {
        return seal(key, nonce, plaintext, null);
    }

    /**
     * 使用 ChaCha20-Poly1305 加密并返回合并格式 {@code ciphertext || tag(16B)}。
     *
     * @param key       32 字节密钥
     * @param nonce     12 字节不重复 Nonce
     * @param plaintext 待加密明文字节（允许为空数组）
     * @param aad       可选附加认证数据（可为 {@code null} 或空数组）
     * @return 合并密文字节数组
     * @throws GmkitException 必填参数为 {@code null} 或密钥/Nonce 长度非法时抛出
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        Bytes.requireLength(key, KEY_LENGTH, "ChaCha20-Poly1305 key");
        Bytes.requireLength(nonce, NONCE_LENGTH, "ChaCha20-Poly1305 nonce");
        Bytes.requireNonNull(plaintext, "ChaCha20-Poly1305 plaintext");
        return process(true, key, nonce, plaintext, aad);
    }

    /**
     * 验证并解密 ChaCha20-Poly1305 合并密文 {@code ciphertext || tag(16B)}（无附加认证数据）。
     *
     * @param key    32 字节密钥
     * @param nonce  12 字节 Nonce
     * @param sealed 合并密文字节
     * @return 解密后的原始明文字节
     * @throws GmkitException 参数非法或认证标签校验失败时抛出
     */
    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed) {
        return open(key, nonce, sealed, null);
    }

    /**
     * 验证并解密 ChaCha20-Poly1305 合并密文 {@code ciphertext || tag(16B)}。
     *
     * @param key    32 字节密钥
     * @param nonce  12 字节 Nonce
     * @param sealed 合并密文字节
     * @param aad    可选附加认证数据
     * @return 解密后的原始明文字节
     * @throws GmkitException 参数非法或认证标签校验失败时抛出
     */
    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed, byte[] aad) {
        Bytes.requireLength(key, KEY_LENGTH, "ChaCha20-Poly1305 key");
        Bytes.requireLength(nonce, NONCE_LENGTH, "ChaCha20-Poly1305 nonce");
        Bytes.requireNonNull(sealed, "ChaCha20-Poly1305 sealed payload");
        if (sealed.length < TAG_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "ChaCha20-Poly1305 密文长度不足 16 字节标签长度",
                "Invalid ChaCha20-Poly1305 sealed payload: shorter than 16-byte tag"));
        }
        return process(false, key, nonce, sealed, aad);
    }

    /**
     * 使用 ChaCha20-Poly1305 执行分离式加密。
     *
     * @param key       32 字节密钥
     * @param nonce     12 字节 Nonce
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
     * 验证分离标签并解密 ChaCha20-Poly1305 密文。
     *
     * @param key        32 字节密钥
     * @param nonce      12 字节 Nonce
     * @param ciphertext 不含标签的密文字节
     * @param tag        16 字节认证标签
     * @param aad        可选附加认证数据
     * @return 解密后的原始明文字节
     * @throws GmkitException 参数非法或认证失败时抛出
     */
    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] tag, byte[] aad) {
        Bytes.requireNonNull(ciphertext, "ChaCha20-Poly1305 ciphertext");
        Bytes.requireLength(tag, TAG_LENGTH, "ChaCha20-Poly1305 tag");
        return open(key, nonce, Bytes.concat(ciphertext, tag), aad);
    }

    private static byte[] process(boolean forEncryption, byte[] key, byte[] nonce, byte[] input, byte[] aad) {
        return ChaCha20JcaBridge.process(forEncryption, key, nonce, input, aad);
    }
}
