package cn.gmkit.pqc;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * NIST FIPS 204 ML-DSA（{@code ML-DSA-65} / {@code ML-DSA-87}）后量子数字签名工具类。
 */
public final class MlDsa {

    /** FIPS 204 域分隔上下文最大字节数。 */
    public static final int MAX_CONTEXT_LENGTH = 255;

    private MlDsa() {
    }

    /**
     * 使用默认安全随机源生成指定参数集的 ML-DSA 密钥对。
     *
     * @param variant 参数集（{@link MlDsaVariant#ML_DSA_65} 或 {@link MlDsaVariant#ML_DSA_87}）
     * @return 原始字节编码的 {@link ByteKeyPair}
     * @throws GmkitException {@code variant} 为 {@code null} 时抛出
     */
    public static ByteKeyPair keygen(MlDsaVariant variant) {
        Checks.requireNonNull(variant, "ML-DSA variant");
        byte[] seed = new byte[variant.seedLength()];
        GmSecurityContexts.defaults().secureRandom().nextBytes(seed);
        return keygen(variant, seed);
    }

    /**
     * 使用 32 字节确定性种子 {@code xi} 生成 ML-DSA 密钥对。
     *
     * @param variant 参数集
     * @param seed    32 字节确定性种子
     * @return 原始字节编码的 {@link ByteKeyPair}
     * @throws GmkitException 参数为空或种子长度不是 32 字节时抛出
     */
    public static ByteKeyPair keygen(MlDsaVariant variant, byte[] seed) {
        Checks.requireNonNull(variant, "ML-DSA variant");
        Bytes.requireLength(seed, variant.seedLength(), variant.name() + " seed");
        try {
            MLDSAPrivateKeyParameters priv = new MLDSAPrivateKeyParameters(variant.bcParams(), seed);
            byte[] sk = priv.getParametersWithFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY).getEncoded();
            byte[] pk = priv.getPublicKey();
            return new ByteKeyPair(pk, sk);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 密钥对生成失败",
                variant.name() + " key generation failed"), ex);
        }
    }

    /**
     * 使用默认对冲随机签名模式（无上下文）对消息生成 ML-DSA 签名。
     *
     * @param variant   参数集
     * @param secretKey 展开私钥字节（ML-DSA-65 为 4032B，ML-DSA-87 为 4896B）
     * @param message   待签名原始消息字节
     * @return 签名字节数组（ML-DSA-65 为 3309B，ML-DSA-87 为 4627B）
     * @throws GmkitException 参数为空或私钥长度非法时抛出
     */
    public static byte[] sign(MlDsaVariant variant, byte[] secretKey, byte[] message) {
        return sign(variant, secretKey, message, null, false);
    }

    /**
     * 使用可选域分隔上下文与确定性/随机化模式生成 ML-DSA 签名。
     *
     * @param variant       参数集
     * @param secretKey     展开私钥字节
     * @param message       待签名原始消息字节
     * @param context       可选域分隔上下文（可为 {@code null}，长度不超过 255 字节）
     * @param deterministic 为 {@code true} 时使用确定性模式；为 {@code false} 时混入 32 字节随机对冲熵
     * @return 签名字节数组
     * @throws GmkitException 私钥长度非法或 {@code context} 超过 255 字节时抛出
     */
    public static byte[] sign(
        MlDsaVariant variant,
        byte[] secretKey,
        byte[] message,
        byte[] context,
        boolean deterministic
    ) {
        Checks.requireNonNull(variant, "ML-DSA variant");
        Bytes.requireLength(secretKey, variant.secretKeyLength(), variant.name() + " secretKey");
        Bytes.requireNonNull(message, variant.name() + " message");
        validateContext(context);
        if (!deterministic && (context == null || context.length == 0)) {
            byte[] jcaSig = PqcJcaBridge.trySignHedgedNoContext(variant, secretKey, message);
            if (jcaSig != null) {
                return jcaSig;
            }
        }

        try {
            MLDSAPrivateKeyParameters priv = new MLDSAPrivateKeyParameters(variant.bcParams(), secretKey);
            CipherParameters params = deterministic
                ? priv
                : new ParametersWithRandom(priv, GmSecurityContexts.defaults().secureRandom());
            if (context != null && context.length > 0) {
                params = new ParametersWithContext(params, context);
            }
            MLDSASigner signer = new MLDSASigner();
            signer.init(true, params);
            signer.update(message, 0, message.length);
            return signer.generateSignature();
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 签名失败",
                variant.name() + " signing failed"), ex);
        }
    }

    /**
     * 验证 ML-DSA 数字签名（无域分隔上下文）。
     *
     * @param variant   参数集
     * @param publicKey 公钥字节（ML-DSA-65 为 1952B，ML-DSA-87 为 2592B）
     * @param message   原始消息字节
     * @param signature 待验证签名字节
     * @return 签名有效返回 {@code true}，否则返回 {@code false}
     * @throws GmkitException 公钥长度非法或参数为 {@code null} 时抛出
     */
    public static boolean verify(MlDsaVariant variant, byte[] publicKey, byte[] message, byte[] signature) {
        return verify(variant, publicKey, message, signature, null);
    }

    /**
     * 验证带可选域分隔上下文的 ML-DSA 数字签名。
     *
     * @param variant   参数集
     * @param publicKey 公钥字节
     * @param message   原始消息字节
     * @param signature 待验证签名字节
     * @param context   可选域分隔上下文（须与签名端一致）
     * @return 签名有效返回 {@code true}，签名长度不符、篡改或验签失败返回 {@code false}
     * @throws GmkitException 公钥长度非法、参数为 {@code null} 或 {@code context} 超过 255 字节时抛出
     */
    public static boolean verify(
        MlDsaVariant variant,
        byte[] publicKey,
        byte[] message,
        byte[] signature,
        byte[] context
    ) {
        Checks.requireNonNull(variant, "ML-DSA variant");
        Bytes.requireLength(publicKey, variant.publicKeyLength(), variant.name() + " publicKey");
        Bytes.requireNonNull(message, variant.name() + " message");
        Bytes.requireNonNull(signature, variant.name() + " signature");
        validateContext(context);
        if (signature.length != variant.signatureLength()) {
            return false;
        }
        if (context == null || context.length == 0) {
            Boolean jcaVerified = PqcJcaBridge.tryVerifyNoContext(variant, publicKey, message, signature);
            if (jcaVerified != null) {
                return jcaVerified.booleanValue();
            }
        }
        try {
            MLDSAPublicKeyParameters pub = new MLDSAPublicKeyParameters(variant.bcParams(), publicKey);
            CipherParameters params = (context != null && context.length > 0)
                ? new ParametersWithContext(pub, context)
                : pub;
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, params);
            verifier.update(message, 0, message.length);
            return verifier.verifySignature(signature);
        } catch (Exception ex) {
            return false;
        }
    }

    private static void validateContext(byte[] context) {
        if (context != null && context.length > MAX_CONTEXT_LENGTH) {
            throw new GmkitException(Messages.bilingual(
                "ML-DSA context 长度不能超过 255 字节，实际为 " + context.length,
                "Invalid ML-DSA context length: expected at most 255 bytes, got " + context.length));
        }
    }
}
