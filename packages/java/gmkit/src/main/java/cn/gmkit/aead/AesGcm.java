package cn.gmkit.aead;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.modes.GCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES-GCM 认证加密工具类（NIST SP 800-38D，支持 128 位与 256 位密钥，推荐 256 位 {@code AES-256-GCM}）。
 * <p>
 * 在标准 JVM 上优先委托 JCA {@code AES/GCM/NoPadding} 以利用 CPU AES-NI / ARMv8 硬件指令集；
 * 若运行在受密钥策略限制的旧版 Java 8 环境则自动回退至内置 BouncyCastle 引擎。
 */
public final class AesGcm {

    /** AEAD 认证标签固定字节数（128 位）。 */
    public static final int TAG_LENGTH = 16;

    /** AES-GCM 标准 Nonce 字节数（96 位）。 */
    public static final int NONCE_LENGTH = 12;

    /** AES-128 密钥字节数（16 字节）。 */
    public static final int KEY_128_LENGTH = 16;

    /** AES-256 密钥字节数（32 字节）。 */
    public static final int KEY_256_LENGTH = 32;

    private AesGcm() {
    }

    /**
     * 生成默认 256 位（32 字节）AES-GCM 随机密钥。
     *
     * @return 32 字节随机密钥
     */
    public static byte[] generateKey() {
        return generateKey(256);
    }

    /**
     * 生成指定位数的 AES-GCM 随机密钥。
     *
     * @param bits 密钥位数，支持 {@code 128} 或 {@code 256}
     * @return 随机密钥字节数组
     * @throws GmkitException {@code bits} 不是 128 或 256 时抛出
     */
    public static byte[] generateKey(int bits) {
        if (bits != 128 && bits != 256) {
            throw new GmkitException(Messages.bilingual(
                "AES-GCM 密钥位数仅支持 128 或 256，实际为 " + bits,
                "Unsupported AES-GCM key size: expected 128 or 256 bits, got " + bits));
        }
        byte[] key = new byte[bits >>> 3];
        GmSecurityContexts.defaults().secureRandom().nextBytes(key);
        return key;
    }

    /**
     * 生成 12 字节 AES-GCM 随机 Nonce。
     *
     * @return 12 字节随机 Nonce
     */
    public static byte[] generateNonce() {
        byte[] nonce = new byte[NONCE_LENGTH];
        GmSecurityContexts.defaults().secureRandom().nextBytes(nonce);
        return nonce;
    }

    /**
     * 使用 AES-GCM 加密并返回合并格式 {@code ciphertext || tag(16B)}（无附加认证数据）。
     *
     * @param key       16 或 32 字节密钥
     * @param nonce     12 字节不重复 Nonce
     * @param plaintext 待加密明文字节
     * @return 末尾附带 16 字节认证标签的密文字节
     * @throws GmkitException 参数为空或长度非法时抛出
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext) {
        return seal(key, nonce, plaintext, null);
    }

    /**
     * 使用 AES-GCM 加密并返回合并格式 {@code ciphertext || tag(16B)}。
     *
     * @param key       16 或 32 字节密钥
     * @param nonce     12 字节不重复 Nonce
     * @param plaintext 待加密明文字节
     * @param aad       可选附加认证数据（可为 {@code null}）
     * @return 末尾附带 16 字节认证标签的密文字节
     * @throws GmkitException 参数为空或长度非法时抛出
     */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad) {
        validateAesKey(key);
        Bytes.requireLength(nonce, NONCE_LENGTH, "AES-GCM nonce");
        Bytes.requireNonNull(plaintext, "AES-GCM plaintext");

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (Exception jcaError) {
            return bcProcess(true, key, nonce, plaintext, aad);
        }
    }

    /**
     * 验证并解密 AES-GCM 合并格式 {@code ciphertext || tag(16B)}（无附加认证数据）。
     *
     * @param key    16 或 32 字节密钥
     * @param nonce  12 字节 Nonce
     * @param sealed 合并密文 {@code ciphertext || tag(16B)}
     * @return 验证通过并解密后的原始明文字节
     * @throws GmkitException 参数非法或认证标签校验失败时抛出
     */
    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed) {
        return open(key, nonce, sealed, null);
    }

    /**
     * 验证并解密 AES-GCM 合并格式 {@code ciphertext || tag(16B)}。
     *
     * @param key    16 或 32 字节密钥
     * @param nonce  12 字节 Nonce
     * @param sealed 合并密文 {@code ciphertext || tag(16B)}
     * @param aad    可选附加认证数据（须与加密端一致）
     * @return 验证通过并解密后的原始明文字节
     * @throws GmkitException 参数非法或认证标签校验失败时抛出
     */
    public static byte[] open(byte[] key, byte[] nonce, byte[] sealed, byte[] aad) {
        validateAesKey(key);
        Bytes.requireLength(nonce, NONCE_LENGTH, "AES-GCM nonce");
        Bytes.requireNonNull(sealed, "AES-GCM sealed payload");
        if (sealed.length < TAG_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "AES-GCM 密文长度不足 16 字节标签长度",
                "Invalid AES-GCM sealed payload: shorter than 16-byte tag"));
        }

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, nonce));
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(sealed);
        } catch (javax.crypto.AEADBadTagException tagError) {
            throw new GmkitException(Messages.bilingual("AES-GCM 认证标签校验失败", "AES-GCM authentication failed"), tagError);
        } catch (Exception jcaError) {
            return bcProcess(false, key, nonce, sealed, aad);
        }
    }

    /**
     * 使用 AES-GCM 执行分离式加密，独立返回密文与 16 字节认证标签。
     *
     * @param key       16 或 32 字节密钥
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
     * 验证分离的 16 字节标签并解密 AES-GCM 密文。
     *
     * @param key        16 或 32 字节密钥
     * @param nonce      12 字节 Nonce
     * @param ciphertext 不含标签的密文字节
     * @param tag        16 字节认证标签
     * @param aad        可选附加认证数据
     * @return 解密后的原始明文字节
     * @throws GmkitException 参数非法或认证标签校验失败时抛出
     */
    public static byte[] decrypt(byte[] key, byte[] nonce, byte[] ciphertext, byte[] tag, byte[] aad) {
        Bytes.requireNonNull(ciphertext, "AES-GCM ciphertext");
        Bytes.requireLength(tag, TAG_LENGTH, "AES-GCM tag");
        return open(key, nonce, Bytes.concat(ciphertext, tag), aad);
    }

    private static void validateAesKey(byte[] key) {
        Bytes.requireNonNull(key, "AES-GCM key");
        if (key.length != KEY_128_LENGTH && key.length != KEY_256_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "AES-GCM 密钥长度必须为 16 或 32 字节，实际为 " + key.length + " 字节",
                "Invalid AES-GCM key length: expected 16 or 32 bytes, got " + key.length));
        }
    }

    private static byte[] bcProcess(boolean forEncryption, byte[] key, byte[] nonce, byte[] input, byte[] aad) {
        try {
            GCMModeCipher cipher = GCMBlockCipher.newInstance(AESEngine.newInstance());
            byte[] cleanAad = (aad != null && aad.length > 0) ? aad : null;
            cipher.init(forEncryption, new AEADParameters(new KeyParameter(key), TAG_LENGTH * 8, nonce, cleanAad));
            byte[] out = new byte[cipher.getOutputSize(input.length)];
            int len = cipher.processBytes(input, 0, input.length, out, 0);
            len += cipher.doFinal(out, len);
            return len == out.length ? out : Bytes.copyOfRange(out, 0, len);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual("AES-GCM 认证标签校验失败", "AES-GCM authentication failed"), ex);
        }
    }
}
