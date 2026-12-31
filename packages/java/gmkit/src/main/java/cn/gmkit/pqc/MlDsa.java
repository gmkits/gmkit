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

import java.util.Arrays;

/**
 * NIST FIPS 204 ML-DSA（{@code ML-DSA-65} / {@code ML-DSA-87}）后量子数字签名工具类。
 * <p>
 * 通过 Multi-Release JAR 在 JDK 25+ 对无上下文对冲签名与验签优先委托 JEP 497 原生 {@link java.security.Signature}，
 * 对带域分隔 {@code context}、确定性签名（{@code deterministic = true}）及 JDK 8~24 环境自动使用 BouncyCastle 实现。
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
        try {
            GmSecurityContexts.defaults().secureRandom().nextBytes(seed);
            return keygen(variant, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * 使用 32 字节确定性种子 {@code xi} 生成 ML-DSA 密钥对。
     *
     * @param variant 参数集
     * @param seed    32 字节确定性种子
     * @return 原始字节编码的 {@link ByteKeyPair}
     * @throws GmkitException {@code variant} 或 {@code seed} 为 {@code null}，或种子长度不是 32 字节时抛出
     */
    public static ByteKeyPair keygen(MlDsaVariant variant, byte[] seed) {
        Checks.requireNonNull(variant, "ML-DSA variant");
        Bytes.requireLength(seed, variant.seedLength(), variant.name() + " seed");
        MLDSAPrivateKeyParameters priv = null;
        MLDSAPrivateKeyParameters expanded = null;
        byte[] sk = null;
        try {
            priv = new MLDSAPrivateKeyParameters(variant.bcParams(), seed);
            expanded = priv.getParametersWithFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY);
            sk = expanded.getEncoded();
            byte[] pk = priv.getPublicKey();
            return new ByteKeyPair(pk, sk);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 密钥对生成失败",
                variant.name() + " key generation failed"), ex);
        } finally {
            if (sk != null) {
                Arrays.fill(sk, (byte) 0);
            }
            if (expanded != null && expanded != priv) {
                expanded.destroy();
            }
            if (priv != null) {
                priv.destroy();
            }
        }
    }

    /**
     * 使用默认对冲随机签名模式（无上下文）对消息生成 ML-DSA 签名。
     *
     * @param variant   参数集
     * @param secretKey 展开私钥字节（ML-DSA-65 为 4032B，ML-DSA-87 为 4896B）
     * @param message   待签名原始消息字节（允许为空数组）
     * @return 签名字节数组（ML-DSA-65 为 3309B，ML-DSA-87 为 4627B）
     * @throws GmkitException 必填参数为 {@code null}、私钥长度非法或展开私钥结构损坏时抛出
     */
    public static byte[] sign(MlDsaVariant variant, byte[] secretKey, byte[] message) {
        return sign(variant, secretKey, message, null, false);
    }

    /**
     * 使用可选域分隔上下文与确定性/随机化模式生成 ML-DSA 签名。
     *
     * @param variant       参数集
     * @param secretKey     展开私钥字节
     * @param message       待签名原始消息字节（允许为空数组）
     * @param context       可选域分隔上下文（可为 {@code null} 或空数组，长度不超过 255 字节）
     * @param deterministic 为 {@code true} 时使用确定性模式；为 {@code false} 时混入 32 字节随机对冲熵
     * @return 签名字节数组
     * @throws GmkitException 必填参数为 {@code null}、私钥长度非法、展开私钥结构损坏或 {@code context} 超过 255 字节时抛出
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
        validateExpandedSecretKeyCoefficients(variant, secretKey);

        MLDSAPrivateKeyParameters priv = null;
        try {
            // 先校验展开私钥（eta 系数范围、t0 与 tr = SHAKE256(rho || t1) 一致性），
            // 确保 JDK 25 SunProvider 不会因损坏私钥产出故障签名或陷入拒绝采样死循环。
            priv = new MLDSAPrivateKeyParameters(variant.bcParams(), secretKey);
            if (!deterministic && !Checks.hasBytes(context)) {
                byte[] jcaSig = PqcJcaBridge.trySignHedgedNoContext(variant, secretKey, message);
                if (jcaSig != null) {
                    return jcaSig;
                }
            }

            CipherParameters params = deterministic
                ? priv
                : new ParametersWithRandom(priv, GmSecurityContexts.defaults().secureRandom());
            if (Checks.hasBytes(context)) {
                params = new ParametersWithContext(params, context);
            }
            MLDSASigner signer = new MLDSASigner();
            signer.init(true, params);
            signer.update(message, 0, message.length);
            return signer.generateSignature();
        } catch (GmkitException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 签名失败",
                variant.name() + " signing failed"), ex);
        } finally {
            if (priv != null) {
                priv.destroy();
            }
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
     * @throws GmkitException 必填参数为 {@code null} 或公钥长度非法时抛出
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
     * @throws GmkitException 必填参数为 {@code null}、公钥长度非法或 {@code context} 超过 255 字节时抛出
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
        if (!Checks.hasBytes(context)) {
            Boolean jcaVerified = PqcJcaBridge.tryVerifyNoContext(variant, publicKey, message, signature);
            if (jcaVerified != null) {
                return jcaVerified.booleanValue();
            }
        }
        try {
            MLDSAPublicKeyParameters pub = new MLDSAPublicKeyParameters(variant.bcParams(), publicKey);
            CipherParameters params = Checks.hasBytes(context)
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

    private static void validateExpandedSecretKeyCoefficients(MlDsaVariant variant, byte[] sk) {
        if (variant == MlDsaVariant.ML_DSA_65) {
            // FIPS 204 ML-DSA-65 (eta=4)：s1 (640B) + s2 (768B) 位于 [128..1536)，每个 4-bit 系数须 <= 2*eta = 8。
            for (int i = 128; i < 1536; i++) {
                int b = sk[i] & 0xff;
                if ((b & 0x0f) > 8 || (b >>> 4) > 8) {
                    throw new GmkitException(Messages.bilingual(
                        "ML-DSA-65 展开私钥 s1/s2 系数超出 FIPS 204 [-4, 4] 合法范围",
                        "Invalid ML-DSA-65 secretKey: s1/s2 coefficient out of [-4, 4] range"));
                }
            }
        } else {
            // FIPS 204 ML-DSA-87 (eta=2)：s1 (672B) + s2 (768B) 位于 [128..1568)，每 3 字节打包 8 个 3-bit 系数，须 <= 2*eta = 4。
            for (int i = 128; i < 1568; i += 3) {
                int v = (sk[i] & 0xff) | ((sk[i + 1] & 0xff) << 8) | ((sk[i + 2] & 0xff) << 16);
                for (int k = 0; k < 8; k++) {
                    if (((v >>> (k * 3)) & 0x07) > 4) {
                        throw new GmkitException(Messages.bilingual(
                            "ML-DSA-87 展开私钥 s1/s2 系数超出 FIPS 204 [-2, 2] 合法范围",
                            "Invalid ML-DSA-87 secretKey: s1/s2 coefficient out of [-2, 2] range"));
                    }
                }
            }
        }
    }
}
