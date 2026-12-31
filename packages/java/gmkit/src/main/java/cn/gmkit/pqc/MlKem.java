package cn.gmkit.pqc;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;

import javax.security.auth.DestroyFailedException;
import java.util.Arrays;

/**
 * NIST FIPS 203 ML-KEM（{@code ML-KEM-768} / {@code ML-KEM-1024}）后量子密钥封装工具类。
 * <p>
 * 公钥、展开私钥与封装密文格式严格遵循 FIPS 203 标准原始字节编码，与 TypeScript {@code gmkitx/pqc} 字节级互通。
 * 通过 Multi-Release JAR 在 JDK 25+ 优先委托 JEP 496 原生 {@code javax.crypto.KEM}，在 JDK 8~24 或受限 JCA 环境下自动使用 BouncyCastle 实现。
 */
public final class MlKem {

    /** 确定性封装随机输入字节长度（32 字节）。 */
    public static final int ENCAPSULATE_SEED_LENGTH = 32;

    private MlKem() {
    }

    /**
     * 使用默认安全随机源生成指定参数集的 ML-KEM 密钥对。
     *
     * @param variant 参数集（{@link MlKemVariant#ML_KEM_768} 或 {@link MlKemVariant#ML_KEM_1024}）
     * @return 原始字节编码的 {@link ByteKeyPair}
     * @throws GmkitException {@code variant} 为 {@code null} 时抛出
     */
    public static ByteKeyPair keygen(MlKemVariant variant) {
        Checks.requireNonNull(variant, "ML-KEM variant");
        byte[] seed = new byte[variant.seedLength()];
        try {
            GmSecurityContexts.defaults().secureRandom().nextBytes(seed);
            return keygen(variant, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    /**
     * 使用 64 字节确定性种子 {@code d || z} 生成 ML-KEM 密钥对。
     *
     * @param variant 参数集
     * @param seed    64 字节确定性种子
     * @return 原始字节编码的 {@link ByteKeyPair}
     * @throws GmkitException {@code variant} 或 {@code seed} 为 {@code null}，或种子长度不是 64 字节时抛出
     */
    public static ByteKeyPair keygen(MlKemVariant variant, byte[] seed) {
        Checks.requireNonNull(variant, "ML-KEM variant");
        Bytes.requireLength(seed, variant.seedLength(), variant.name() + " seed");
        MLKEMPrivateKeyParameters priv = null;
        MLKEMPrivateKeyParameters expanded = null;
        byte[] sk = null;
        try {
            priv = new MLKEMPrivateKeyParameters(variant.bcParams(), seed);
            expanded = priv.getParametersWithFormat(MLKEMPrivateKeyParameters.EXPANDED_KEY);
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
     * 使用安全随机源对接收方公钥执行 ML-KEM 密钥封装。
     *
     * @param variant   参数集
     * @param publicKey 接收方原始公钥字节（ML-KEM-768 为 1184B，ML-KEM-1024 为 1568B）
     * @return 包含封装密文与 32 字节共享密钥的 {@link KemEncapsulation}
     * @throws GmkitException 参数为 {@code null}、公钥长度非法或编码不符合 FIPS 203 模数范围检查时抛出
     */
    public static KemEncapsulation encapsulate(MlKemVariant variant, byte[] publicKey) {
        Checks.requireNonNull(variant, "ML-KEM variant");
        Bytes.requireLength(publicKey, variant.publicKeyLength(), variant.name() + " publicKey");
        KemEncapsulation jcaEnc = PqcJcaBridge.tryEncapsulateRandom(variant, publicKey);
        if (jcaEnc != null) {
            return jcaEnc;
        }
        byte[] rand = new byte[ENCAPSULATE_SEED_LENGTH];
        try {
            GmSecurityContexts.defaults().secureRandom().nextBytes(rand);
            return encapsulate(variant, publicKey, rand);
        } finally {
            Arrays.fill(rand, (byte) 0);
        }
    }

    /**
     * 使用 32 字节确定性随机输入对接收方公钥执行 ML-KEM 密钥封装（供跨语言向量测试与确定性重放检查使用）。
     *
     * @param variant   参数集
     * @param publicKey 接收方原始公钥字节
     * @param seed      32 字节封装随机输入
     * @return 包含封装密文与 32 字节共享密钥的 {@link KemEncapsulation}
     * @throws GmkitException 参数为 {@code null}、公钥或种子长度非法，或公钥编码不符合 FIPS 203 模数范围检查时抛出
     */
    public static KemEncapsulation encapsulate(MlKemVariant variant, byte[] publicKey, byte[] seed) {
        Checks.requireNonNull(variant, "ML-KEM variant");
        Bytes.requireLength(publicKey, variant.publicKeyLength(), variant.name() + " publicKey");
        Bytes.requireLength(seed, ENCAPSULATE_SEED_LENGTH, variant.name() + " encapsulate seed");
        SecretWithEncapsulation swe = null;
        byte[] ss = null;
        try {
            MLKEMPublicKeyParameters pub = new MLKEMPublicKeyParameters(variant.bcParams(), publicKey);
            swe = MLKEMGenerator.internalGenerateEncapsulated(pub, seed);
            byte[] ct = Bytes.clone(swe.getEncapsulation());
            ss = Bytes.clone(swe.getSecret());
            return new KemEncapsulation(ct, ss);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 密钥封装失败，请检查公钥编码合法性",
                variant.name() + " encapsulation failed"), ex);
        } finally {
            if (ss != null) {
                Arrays.fill(ss, (byte) 0);
            }
            if (swe != null) {
                try {
                    swe.destroy();
                } catch (DestroyFailedException ignored) {
                    // 忽略不可销毁实现
                }
            }
        }
    }

    /**
     * 使用展开私钥解封装 ML-KEM 密文，恢复 32 字节共享密钥（遵循 FIPS 203 隐式拒绝语义）。
     *
     * @param variant    参数集
     * @param secretKey  接收方展开私钥字节（ML-KEM-768 为 2400B，ML-KEM-1024 为 3168B）
     * @param ciphertext 封装密文字节（ML-KEM-768 为 1088B，ML-KEM-1024 为 1568B）
     * @return 32 字节共享密钥
     * @throws GmkitException 参数为 {@code null}、私钥/密文长度不符，或展开私钥未通过 FIPS 203 §7.3 公钥哈希一致性校验时抛出
     */
    public static byte[] decapsulate(MlKemVariant variant, byte[] secretKey, byte[] ciphertext) {
        Checks.requireNonNull(variant, "ML-KEM variant");
        Bytes.requireLength(secretKey, variant.secretKeyLength(), variant.name() + " secretKey");
        Bytes.requireLength(ciphertext, variant.ciphertextLength(), variant.name() + " ciphertext");
        byte[] jcaSecret = PqcJcaBridge.tryDecapsulate(variant, secretKey, ciphertext);
        if (jcaSecret != null) {
            return jcaSecret;
        }
        MLKEMPrivateKeyParameters priv = null;
        try {
            priv = new MLKEMPrivateKeyParameters(variant.bcParams(), secretKey);
            MLKEMExtractor extractor = new MLKEMExtractor(priv);
            return extractor.extractSecret(ciphertext);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 解封装失败",
                variant.name() + " decapsulation failed"), ex);
        } finally {
            if (priv != null) {
                priv.destroy();
            }
        }
    }
}
