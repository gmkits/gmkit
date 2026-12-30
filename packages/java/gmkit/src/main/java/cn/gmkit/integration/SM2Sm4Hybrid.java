package cn.gmkit.integration;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmSecurityContext;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.core.Texts;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm4.SM4;
import cn.gmkit.sm4.SM4CipherResult;
import cn.gmkit.sm4.SM4Options;

import java.nio.charset.Charset;
import java.util.Arrays;

/**
 * 面向后端场景的 SM2 + SM4 混合加密入口。
 * <p>
 * 该类型负责统一封装一次性 SM4 会话密钥生成、SM2 会话密钥保护以及业务密文与元数据的打包逻辑，
 * 适合用接收方 SM2 公钥保护较大业务数据。返回值是 Java 值对象；跨服务传输或持久化时，
 * 调用方仍需定义带版本的字段编码和密钥标识，不能把该对象当作稳定的线协议。
 * <p>
 * 默认情况下使用 {@code SM4-GCM + 随机 nonce + 16 字节 tag}，
 * 也可以显式传入 {@link SM4Options} 选择受认证的 AEAD 模式（{@code GCM} 或 {@code CCM}）并指定 IV、AAD 等参数。
 */
public final class SM2Sm4Hybrid {

    private static final int BLOCK_IV_LENGTH = 16;
    private static final int AEAD_IV_LENGTH = 12;
    private static final int DEFAULT_TAG_LENGTH = 16;

    private final GmSecurityContext securityContext;
    private final SM2 sm2;
    private final SM4 sm4;

    /**
     * 创建一个使用默认安全上下文的混合加密入口。
     */
    public SM2Sm4Hybrid() {
        this(null);
    }

    /**
     * 创建一个绑定指定安全上下文的混合加密入口。
     *
     * @param securityContext Provider 和随机源配置；传入 {@code null} 时回退为默认安全上下文
     */
    public SM2Sm4Hybrid(GmSecurityContext securityContext) {
        this.securityContext = Checks.defaultIfNull(securityContext, GmSecurityContexts.defaults());
        this.sm2 = new SM2(this.securityContext);
        this.sm4 = new SM4(this.securityContext);
    }

    /**
     * 使用默认混合加密配置加密字节数组。
     *
     * @param publicKeyHex SM2 公钥十六进制字符串
     * @param plaintext    原文字节数组
     * @return 混合加密载荷
     */
    public SM2Sm4HybridPayload encrypt(String publicKeyHex, byte[] plaintext) {
        return encrypt(publicKeyHex, plaintext, null);
    }

    /**
     * 使用默认混合加密配置加密 UTF-8 文本。
     *
     * @param publicKeyHex SM2 公钥十六进制字符串
     * @param plaintext    原文字符串
     * @return 混合加密载荷
     */
    public SM2Sm4HybridPayload encrypt(String publicKeyHex, String plaintext) {
        return encrypt(publicKeyHex, plaintext, Texts.UTF_8, null);
    }

    /**
     * 使用指定字符集与 SM4 选项加密文本。
     *
     * @param publicKeyHex SM2 公钥十六进制字符串
     * @param plaintext    原文字符串
     * @param charset      字符集；传入 {@code null} 时默认使用 UTF-8
     * @param options      SM4 配置；传入 {@code null} 时使用默认的 GCM 配置
     * @return 混合加密载荷
     */
    public SM2Sm4HybridPayload encrypt(String publicKeyHex, String plaintext, Charset charset, SM4Options options) {
        return encrypt(publicKeyHex, Texts.bytes(plaintext, charset), options);
    }

    /**
     * 使用指定 SM4 选项加密字节数组。
     *
     * @param publicKeyHex SM2 公钥十六进制字符串
     * @param plaintext    原文字节数组
     * @param options      SM4 配置；传入 {@code null} 时使用默认的 GCM 配置
     * @return 混合加密载荷
     */
    public SM2Sm4HybridPayload encrypt(String publicKeyHex, byte[] plaintext, SM4Options options) {
        Checks.requireNonBlank(publicKeyHex, "SM2 public key");
        byte[] plain = Bytes.requireNonNull(plaintext, "hybrid plaintext");
        SM4Options resolvedOptions = resolveEncryptOptions(options);
        byte[] sessionKey = sm4.generateKey();
        try {
            // 先使用接收方公钥封装 16 字节会话密钥，确保非法公钥在对大报文做对称加密前快速失败。
            byte[] encryptedKey = sm2.encrypt(publicKeyHex, sessionKey, SM2CipherMode.C1C3C2);
            SM4CipherResult cipherResult = sm4.encrypt(sessionKey, plain, resolvedOptions);
            return new SM2Sm4HybridPayload(
                encryptedKey,
                cipherResult.ciphertext(),
                resolvedOptions.iv(),
                resolvedOptions.aad(),
                cipherResult.tag(),
                resolvedOptions.mode(),
                resolvedOptions.padding());
        } finally {
            Arrays.fill(sessionKey, (byte) 0);
        }
    }

    /**
     * 解密混合加密载荷并返回原文字节数组。
     *
     * @param privateKeyHex SM2 私钥十六进制字符串
     * @param payload       混合加密载荷
     * @return 原文字节数组
     */
    public byte[] decrypt(String privateKeyHex, SM2Sm4HybridPayload payload) {
        Checks.requireNonBlank(privateKeyHex, "SM2 private key");
        Checks.requireNonNull(payload, "hybrid payload");
        SM4Options decryptOptions = optionsFromPayload(payload);
        byte[] sessionKey = sm2.decrypt(privateKeyHex, payload.encryptedKey(), SM2CipherMode.C1C3C2);
        try {
            return sm4.decrypt(sessionKey, payload.ciphertext(), decryptOptions);
        } finally {
            Arrays.fill(sessionKey, (byte) 0);
        }
    }

    /**
     * 解密混合加密载荷并按 UTF-8 返回明文。
     *
     * @param privateKeyHex SM2 私钥十六进制字符串
     * @param payload       混合加密载荷
     * @return UTF-8 明文
     */
    public String decryptToUtf8(String privateKeyHex, SM2Sm4HybridPayload payload) {
        return Texts.utf8(decrypt(privateKeyHex, payload));
    }

    /**
     * 解密混合加密载荷并按指定字符集返回明文。
     *
     * @param privateKeyHex SM2 私钥十六进制字符串
     * @param payload       混合加密载荷
     * @param charset       字符集；传入 {@code null} 时默认使用 UTF-8
     * @return 指定字符集解码后的明文
     */
    public String decryptToString(String privateKeyHex, SM2Sm4HybridPayload payload, Charset charset) {
        return Texts.text(decrypt(privateKeyHex, payload), charset);
    }

    private SM4Options resolveEncryptOptions(SM4Options options) {
        if (options == null) {
            return SM4Options.builder()
                .mode(SM4CipherMode.GCM)
                .padding(SM4Padding.NONE)
                .iv(generateIv(SM4CipherMode.GCM))
                .tagLength(DEFAULT_TAG_LENGTH)
                .securityContext(securityContext)
                .build();
        }

        SM4CipherMode mode = requireHybridAeadMode(options.mode());
        int resolvedTagLength = options.tagLength() > 0 ? options.tagLength() : DEFAULT_TAG_LENGTH;
        if (mode == SM4CipherMode.GCM && resolvedTagLength != DEFAULT_TAG_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "SM2+SM4 混合加密在 GCM 模式下固定要求 16 字节认证标签",
                "SM2Sm4Hybrid requires a 16-byte authentication tag in GCM mode"));
        }
        byte[] iv = options.iv();
        if (requiresIv(mode) && !Checks.hasBytes(iv)) {
            iv = generateIv(mode);
        }
        return SM4Options.builder()
            .mode(mode)
            .padding(SM4Padding.NONE)
            .iv(iv)
            .aad(options.aad())
            .tagLength(resolvedTagLength)
            .tag(options.tag())
            .securityContext(Checks.defaultIfNull(options.securityContext(), securityContext))
            .build();
    }

    private SM4Options optionsFromPayload(SM2Sm4HybridPayload payload) {
        SM4CipherMode mode = requireHybridAeadMode(payload.mode());
        if (!payload.hasTag()) {
            throw new GmkitException(Messages.bilingual(
                "SM2+SM4 混合解密载荷缺少 AEAD 认证标签",
                "SM2Sm4Hybrid payload is missing required AEAD authentication tag"));
        }
        byte[] tag = payload.tag();
        if (mode == SM4CipherMode.GCM && tag.length != DEFAULT_TAG_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "SM2+SM4 混合解密在 GCM 模式下要求 16 字节认证标签",
                "SM2Sm4Hybrid requires a 16-byte authentication tag in GCM mode"));
        }
        SM4Options.Builder builder = SM4Options.builder()
            .mode(mode)
            .padding(SM4Padding.NONE)
            .securityContext(securityContext);
        if (payload.hasIv()) {
            builder.iv(payload.iv());
        }
        if (payload.hasAad()) {
            builder.aad(payload.aad());
        }
        builder.tag(tag).tagLength(tag.length);
        return builder.build();
    }

    private static SM4CipherMode requireHybridAeadMode(SM4CipherMode mode) {
        if (mode != SM4CipherMode.GCM && mode != SM4CipherMode.CCM) {
            throw new GmkitException(Messages.bilingual(
                "SM2+SM4 混合加密仅允许受认证的 AEAD 模式（GCM 或 CCM），拒绝未认证模式: " + mode,
                "SM2Sm4Hybrid requires an authenticated AEAD mode (GCM or CCM), rejected mode: " + mode));
        }
        return mode;
    }

    private boolean requiresIv(SM4CipherMode mode) {
        return mode != SM4CipherMode.ECB;
    }

    private byte[] generateIv(SM4CipherMode mode) {
        int length = (mode == SM4CipherMode.GCM || mode == SM4CipherMode.CCM) ? AEAD_IV_LENGTH : BLOCK_IV_LENGTH;
        byte[] iv = new byte[length];
        securityContext.secureRandom().nextBytes(iv);
        return iv;
    }
}
