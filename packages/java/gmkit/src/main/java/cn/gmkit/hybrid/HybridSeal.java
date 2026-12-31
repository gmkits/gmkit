package cn.gmkit.hybrid;

import cn.gmkit.aead.AesGcm;
import cn.gmkit.aead.XChaCha20Poly1305;
import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.pqc.KemEncapsulation;
import cn.gmkit.sm4.SM4CipherResult;
import cn.gmkit.sm4.SM4Options;
import cn.gmkit.sm4.SM4Util;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * {@code GMH1} 自描述混合加密信封工具类（与 TypeScript {@code hybridSeal} / {@code hybridOpen} 双向字节级互通）。
 * <p>
 * 二进制布局：{@code magic("GMH1", 4B) || suiteId(1B) || encapsulatedKey || nonce || aeadCiphertext || tag(16B)}。
 * 信封头与 KEM 密文会连同调用方 {@code aad} 一并绑定至对称 AEAD 的认证附加数据，杜绝套件降级与头部篡改。
 */
public final class HybridSeal {

    private static final byte[] GMH1_MAGIC = new byte[]{'G', 'M', 'H', '1'};
    private static final byte[] INFO_SEAL_PREFIX =
        "gmkit-hybrid-seal-v1".getBytes(StandardCharsets.UTF_8);

    private HybridSeal() {
    }

    /**
     * 使用默认套件 {@link HybridSealSuite#SM2_MLKEM768_AES256GCM}（无附加认证数据）封装加密明文。
     *
     * @param recipientPublicKey 接收方 1249 字节 {@code SM2-MLKEM768} 混合公钥
     * @param plaintext          待加密原始明文字节
     * @return {@code GMH1} 二进制混合信封字节数组
     * @throws GmkitException 公钥非法或参数为空时抛出
     */
    public static byte[] seal(byte[] recipientPublicKey, byte[] plaintext) {
        return seal(HybridSealSuite.SM2_MLKEM768_AES256GCM, recipientPublicKey, plaintext, null);
    }

    /**
     * 使用指定混合套件与可选业务 {@code aad} 将明文封装为 {@code GMH1} 二进制混合信封。
     *
     * @param suite              混合加密套件
     * @param recipientPublicKey 接收方混合公钥字节
     * @param plaintext          待加密原始明文字节
     * @param aad                可选业务附加认证数据（可为 {@code null}）
     * @return {@code GMH1} 二进制混合信封字节数组
     * @throws GmkitException 公钥与套件不匹配或参数为空时抛出
     */
    public static byte[] seal(
        HybridSealSuite suite,
        byte[] recipientPublicKey,
        byte[] plaintext,
        byte[] aad
    ) {
        Checks.requireNonNull(suite, "HybridSealSuite");
        Bytes.requireNonNull(recipientPublicKey, "Hybrid recipientPublicKey");
        Bytes.requireNonNull(plaintext, "Hybrid plaintext");

        KemEncapsulation kemRes = HybridKem.encapsulate(suite.kemSuite(), recipientPublicKey);
        byte[] nonce = new byte[suite.nonceLength()];
        GmSecurityContexts.defaults().secureRandom().nextBytes(nonce);
        return sealWithFixedMaterial(suite, kemRes, nonce, plaintext, aad);
    }

    static byte[] sealWithFixedMaterial(
        HybridSealSuite suite,
        KemEncapsulation kemRes,
        byte[] nonce,
        byte[] plaintext,
        byte[] aad
    ) {
        byte[] header = buildHeader(suite.suiteId());
        byte[] sealInfo = Bytes.concat(INFO_SEAL_PREFIX, header);
        byte[] sharedSecret = kemRes.sharedSecret();
        byte[] aeadKey = null;
        try {
            aeadKey = Hkdf.derive(suite.kdfHash(), sharedSecret, nonce, sealInfo, suite.aeadKeyLength());
            byte[] effectiveAad = buildBoundAad(header, kemRes.ciphertext(), aad);

            byte[] aeadSealed;
            if (suite == HybridSealSuite.SM2_MLKEM768_SM4GCM) {
                SM4CipherResult sm4Res = SM4Util.encrypt(
                    aeadKey,
                    plaintext,
                    SM4Options.builder()
                        .mode(SM4CipherMode.GCM)
                        .padding(SM4Padding.NONE)
                        .iv(nonce)
                        .aad(effectiveAad)
                        .tagLength(AesGcm.TAG_LENGTH)
                        .build());
                aeadSealed = Bytes.concat(sm4Res.ciphertext(), sm4Res.tag());
            } else if (suite == HybridSealSuite.X25519_MLKEM768_XCHACHA20POLY1305) {
                aeadSealed = XChaCha20Poly1305.seal(aeadKey, nonce, plaintext, effectiveAad);
            } else {
                aeadSealed = AesGcm.seal(aeadKey, nonce, plaintext, effectiveAad);
            }

            return Bytes.concat(header, kemRes.ciphertext(), nonce, aeadSealed);
        } finally {
            if (sharedSecret != null) Arrays.fill(sharedSecret, (byte) 0);
            if (aeadKey != null) Arrays.fill(aeadKey, (byte) 0);
        }
    }

    /**
     * 验证并开启 {@code GMH1} 混合信封（无业务附加认证数据）。
     *
     * @param recipientSecretKey 接收方 2432 字节混合私钥
     * @param envelope           {@code GMH1} 二进制信封字节
     * @return 验证通过并解密后的原始明文字节
     * @throws GmkitException 信封损坏、套件未知或 AEAD 认证失败时抛出
     */
    public static byte[] open(byte[] recipientSecretKey, byte[] envelope) {
        return open(recipientSecretKey, envelope, null);
    }

    /**
     * 验证并开启带可选业务 {@code aad} 的 {@code GMH1} 混合信封。
     *
     * @param recipientSecretKey 接收方 2432 字节混合私钥
     * @param envelope           {@code GMH1} 二进制信封字节
     * @param aad                可选业务附加认证数据（须与封装时一致）
     * @return 验证通过并解密后的原始明文字节
     * @throws GmkitException 信封损坏、套件未知或 AEAD 认证失败时抛出
     */
    public static byte[] open(byte[] recipientSecretKey, byte[] envelope, byte[] aad) {
        Bytes.requireNonNull(recipientSecretKey, "Hybrid recipientSecretKey");
        Bytes.requireNonNull(envelope, "GMH1 hybrid envelope");
        if (envelope.length < 5) {
            throw new GmkitException(Messages.bilingual(
                "GMH1 混合信封长度不足 5 字节头部",
                "Invalid GMH1 hybrid envelope: truncated header"));
        }
        for (int i = 0; i < 4; i++) {
            if (envelope[i] != GMH1_MAGIC[i]) {
                throw new GmkitException(Messages.bilingual(
                    "GMH1 混合信封魔数错误",
                    "Invalid GMH1 hybrid envelope: bad magic header"));
            }
        }

        HybridSealSuite suite = HybridSealSuite.fromSuiteId(envelope[4]);
        int kemCtLen = suite.kemSuite().ciphertextLength();
        int nonceLen = suite.nonceLength();
        int minLen = 5 + kemCtLen + nonceLen + AesGcm.TAG_LENGTH;
        if (envelope.length < minLen) {
            throw new GmkitException(Messages.bilingual(
                "GMH1 混合信封截断：期望至少 " + minLen + " 字节，实际为 " + envelope.length + " 字节",
                "Invalid GMH1 hybrid envelope: expected at least " + minLen + " bytes, got " + envelope.length));
        }

        byte[] header = Bytes.copyOfRange(envelope, 0, 5);
        int kemEnd = 5 + kemCtLen;
        int nonceEnd = kemEnd + nonceLen;
        byte[] encapsulatedKey = Bytes.copyOfRange(envelope, 5, kemEnd);
        byte[] nonce = Bytes.copyOfRange(envelope, kemEnd, nonceEnd);
        byte[] aeadSealed = Bytes.copyOfRange(envelope, nonceEnd, envelope.length);

        byte[] sharedSecret = null;
        byte[] aeadKey = null;
        try {
            sharedSecret = HybridKem.decapsulate(suite.kemSuite(), recipientSecretKey, encapsulatedKey);
            byte[] sealInfo = Bytes.concat(INFO_SEAL_PREFIX, header);
            aeadKey = Hkdf.derive(suite.kdfHash(), sharedSecret, nonce, sealInfo, suite.aeadKeyLength());
            byte[] effectiveAad = buildBoundAad(header, encapsulatedKey, aad);

            if (suite == HybridSealSuite.SM2_MLKEM768_SM4GCM) {
                int ctLen = aeadSealed.length - AesGcm.TAG_LENGTH;
                byte[] ct = Bytes.copyOfRange(aeadSealed, 0, ctLen);
                byte[] tag = Bytes.copyOfRange(aeadSealed, ctLen, aeadSealed.length);
                return SM4Util.decrypt(
                    aeadKey,
                    ct,
                    SM4Options.builder()
                        .mode(SM4CipherMode.GCM)
                        .padding(SM4Padding.NONE)
                        .iv(nonce)
                        .aad(effectiveAad)
                        .tag(tag)
                        .tagLength(AesGcm.TAG_LENGTH)
                        .build());
            }
            if (suite == HybridSealSuite.X25519_MLKEM768_XCHACHA20POLY1305) {
                return XChaCha20Poly1305.open(aeadKey, nonce, aeadSealed, effectiveAad);
            }
            return AesGcm.open(aeadKey, nonce, aeadSealed, effectiveAad);
        } finally {
            if (sharedSecret != null) Arrays.fill(sharedSecret, (byte) 0);
            if (aeadKey != null) Arrays.fill(aeadKey, (byte) 0);
        }
    }

    private static byte[] buildHeader(byte suiteId) {
        return new byte[]{GMH1_MAGIC[0], GMH1_MAGIC[1], GMH1_MAGIC[2], GMH1_MAGIC[3], suiteId};
    }

    private static byte[] buildBoundAad(byte[] header, byte[] encapsulatedKey, byte[] callerAad) {
        byte[] safeAad = callerAad != null ? callerAad : new byte[0];
        int len = safeAad.length;
        byte[] lenPrefix = new byte[]{
            (byte) (len >>> 24),
            (byte) (len >>> 16),
            (byte) (len >>> 8),
            (byte) len
        };
        return Bytes.concat(header, encapsulatedKey, lenPrefix, safeAad);
    }
}
