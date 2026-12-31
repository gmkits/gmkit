package cn.gmkit.pqc;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.security.auth.DestroyFailedException;
import javax.security.auth.Destroyable;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.ProviderException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * JDK 25+ Multi-Release ML-KEM / ML-DSA 桥接实现（JEP 496 {@link KEM} 与 JEP 497 {@link Signature}）。
 * <p>
 * 静态缓存无状态 {@link KeyFactory} 与 {@link KEM} 实例以消除每次调用的 JCA Provider 查找损耗；
 * 若受限 Provider 不可用或抛出 {@link ProviderException}，返回 {@code null} 无缝回退 BouncyCastle。
 */
final class PqcJcaBridge {

    /** ML-KEM-768 X.509 SPKI 22 字节头（OID 2.16.840.1.101.3.4.4.2）。 */
    private static final byte[] MLKEM768_SPKI = new byte[]{
        0x30, (byte) 0x82, 0x04, (byte) 0xb2, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
        0x03, (byte) 0x82, 0x04, (byte) 0xa1, 0x00
    };

    /** ML-KEM-1024 X.509 SPKI 22 字节头（OID 2.16.840.1.101.3.4.4.3）。 */
    private static final byte[] MLKEM1024_SPKI = new byte[]{
        0x30, (byte) 0x82, 0x06, 0x32, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
        0x03, (byte) 0x82, 0x06, 0x21, 0x00
    };

    /** ML-KEM-768 RFC 9881 展开私钥 PKCS#8 28 字节嵌套 OCTET STRING 头。 */
    private static final byte[] MLKEM768_PKCS8_EXPANDED = new byte[]{
        0x30, (byte) 0x82, 0x09, 0x78, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
        0x04, (byte) 0x82, 0x09, 0x64, 0x04, (byte) 0x82, 0x09, 0x60
    };

    /** ML-KEM-1024 RFC 9881 展开私钥 PKCS#8 28 字节嵌套 OCTET STRING 头。 */
    private static final byte[] MLKEM1024_PKCS8_EXPANDED = new byte[]{
        0x30, (byte) 0x82, 0x0c, 0x78, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03,
        0x04, (byte) 0x82, 0x0c, 0x64, 0x04, (byte) 0x82, 0x0c, 0x60
    };

    /** ML-DSA-65 X.509 SPKI 22 字节头（OID 2.16.840.1.101.3.4.3.18）。 */
    private static final byte[] MLDSA65_SPKI = new byte[]{
        0x30, (byte) 0x82, 0x07, (byte) 0xb2, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        0x03, (byte) 0x82, 0x07, (byte) 0xa1, 0x00
    };

    /** ML-DSA-87 X.509 SPKI 22 字节头（OID 2.16.840.1.101.3.4.3.19）。 */
    private static final byte[] MLDSA87_SPKI = new byte[]{
        0x30, (byte) 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        0x03, (byte) 0x82, 0x0a, 0x21, 0x00
    };

    /** ML-DSA-65 展开私钥 PKCS#8 28 字节嵌套 OCTET STRING 头。 */
    private static final byte[] MLDSA65_PKCS8_EXPANDED = new byte[]{
        0x30, (byte) 0x82, 0x0f, (byte) 0xd8, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        0x04, (byte) 0x82, 0x0f, (byte) 0xc4, 0x04, (byte) 0x82, 0x0f, (byte) 0xc0
    };

    /** ML-DSA-87 展开私钥 PKCS#8 28 字节嵌套 OCTET STRING 头。 */
    private static final byte[] MLDSA87_PKCS8_EXPANDED = new byte[]{
        0x30, (byte) 0x82, 0x13, 0x38, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
        0x04, (byte) 0x82, 0x13, 0x24, 0x04, (byte) 0x82, 0x13, 0x20
    };

    private static volatile KeyFactory kfMlKem768;
    private static volatile KeyFactory kfMlKem1024;
    private static volatile KeyFactory kfMlDsa65;
    private static volatile KeyFactory kfMlDsa87;
    private static volatile KEM cachedMlKem;

    private PqcJcaBridge() {
    }

    /**
     * 返回当前激活的 Multi-Release 后端标识（供打包 JAR 运行时诊断与集成测试校验）。
     *
     * @return 当前激活的后端标识字符串
     */
    static String activeBackend() {
        return "JCA-JDK25";
    }

    private static KeyFactory mlKemKeyFactory(MlKemVariant variant) {
        if (variant == MlKemVariant.ML_KEM_768) {
            KeyFactory kf = kfMlKem768;
            if (kf == null) {
                kf = lookupKeyFactory("ML-KEM-768");
                kfMlKem768 = kf;
            }
            return kf;
        }
        KeyFactory kf = kfMlKem1024;
        if (kf == null) {
            kf = lookupKeyFactory("ML-KEM-1024");
            kfMlKem1024 = kf;
        }
        return kf;
    }

    private static KeyFactory mlDsaKeyFactory(MlDsaVariant variant) {
        if (variant == MlDsaVariant.ML_DSA_65) {
            KeyFactory kf = kfMlDsa65;
            if (kf == null) {
                kf = lookupKeyFactory("ML-DSA-65");
                kfMlDsa65 = kf;
            }
            return kf;
        }
        KeyFactory kf = kfMlDsa87;
        if (kf == null) {
            kf = lookupKeyFactory("ML-DSA-87");
            kfMlDsa87 = kf;
        }
        return kf;
    }

    private static KeyFactory lookupKeyFactory(String alg) {
        try {
            return KeyFactory.getInstance(alg);
        } catch (NoSuchAlgorithmException | RuntimeException ignored) {
            return null;
        }
    }

    private static KEM mlKem() {
        KEM kem = cachedMlKem;
        if (kem == null) {
            try {
                kem = KEM.getInstance("ML-KEM");
                cachedMlKem = kem;
            } catch (NoSuchAlgorithmException | RuntimeException ignored) {
                return null;
            }
        }
        return kem;
    }

    private static void destroyQuietly(Destroyable target) {
        if (target == null) {
            return;
        }
        try {
            target.destroy();
        } catch (DestroyFailedException | RuntimeException ignored) {
            // SunJCE SecretKeySpec 等实现可能不支持原地销毁
        }
    }

    static KemEncapsulation tryEncapsulateRandom(MlKemVariant variant, byte[] publicKey) {
        KeyFactory kf = mlKemKeyFactory(variant);
        KEM kem = mlKem();
        if (kf == null || kem == null) {
            return null;
        }
        byte[] prefix = variant == MlKemVariant.ML_KEM_768 ? MLKEM768_SPKI : MLKEM1024_SPKI;
        byte[] spki = Bytes.concat(prefix, publicKey);
        SecretKey key = null;
        byte[] ss = null;
        try {
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spki));
            KEM.Encapsulated enc = kem.newEncapsulator(pub, GmSecurityContexts.defaults().secureRandom()).encapsulate();
            key = enc.key();
            ss = key.getEncoded();
            return new KemEncapsulation(enc.encapsulation(), ss);
        } catch (ProviderException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 密钥封装失败，请检查公钥编码合法性",
                variant.name() + " encapsulation failed"), ex);
        } finally {
            if (ss != null) {
                Arrays.fill(ss, (byte) 0);
            }
            destroyQuietly(key);
        }
    }

    static byte[] tryDecapsulate(MlKemVariant variant, byte[] secretKey, byte[] ciphertext) {
        KeyFactory kf = mlKemKeyFactory(variant);
        KEM kem = mlKem();
        if (kf == null || kem == null) {
            return null;
        }
        byte[] prefix = variant == MlKemVariant.ML_KEM_768 ? MLKEM768_PKCS8_EXPANDED : MLKEM1024_PKCS8_EXPANDED;
        byte[] pkcs8 = Bytes.concat(prefix, secretKey);
        PrivateKey priv = null;
        SecretKey key = null;
        try {
            priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            key = kem.newDecapsulator(priv).decapsulate(ciphertext);
            return key.getEncoded();
        } catch (ProviderException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 解封装失败",
                variant.name() + " decapsulation failed"), ex);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
            destroyQuietly(key);
            destroyQuietly(priv);
        }
    }

    static byte[] trySignHedgedNoContext(MlDsaVariant variant, byte[] secretKey, byte[] message) {
        KeyFactory kf = mlDsaKeyFactory(variant);
        if (kf == null) {
            return null;
        }
        String alg = variant == MlDsaVariant.ML_DSA_65 ? "ML-DSA-65" : "ML-DSA-87";
        byte[] prefix = variant == MlDsaVariant.ML_DSA_65 ? MLDSA65_PKCS8_EXPANDED : MLDSA87_PKCS8_EXPANDED;
        byte[] pkcs8 = Bytes.concat(prefix, secretKey);
        PrivateKey priv = null;
        try {
            priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            Signature signer = Signature.getInstance(alg);
            signer.initSign(priv, GmSecurityContexts.defaults().secureRandom());
            signer.update(message);
            return signer.sign();
        } catch (NoSuchAlgorithmException | ProviderException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 签名失败",
                variant.name() + " signing failed"), ex);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
            destroyQuietly(priv);
        }
    }

    static Boolean tryVerifyNoContext(MlDsaVariant variant, byte[] publicKey, byte[] message, byte[] signature) {
        KeyFactory kf = mlDsaKeyFactory(variant);
        if (kf == null) {
            return null;
        }
        String alg = variant == MlDsaVariant.ML_DSA_65 ? "ML-DSA-65" : "ML-DSA-87";
        byte[] prefix = variant == MlDsaVariant.ML_DSA_65 ? MLDSA65_SPKI : MLDSA87_SPKI;
        byte[] spki = Bytes.concat(prefix, publicKey);
        try {
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance(alg);
            verifier.initVerify(pub);
            verifier.update(message);
            return Boolean.valueOf(verifier.verify(signature));
        } catch (NoSuchAlgorithmException | ProviderException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            return Boolean.FALSE;
        }
    }
}
