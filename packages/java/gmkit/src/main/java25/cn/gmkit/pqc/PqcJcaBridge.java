package cn.gmkit.pqc;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmSecurityContexts;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import javax.security.auth.DestroyFailedException;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * JDK 25+ Multi-Release ML-KEM / ML-DSA 桥接实现（JEP 496 {@link KEM} 与 JEP 497 {@link Signature}）。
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

    /** ML-KEM-768 RFC 9881 展开私钥 PKCS#8 26 字节嵌套 OCTET STRING 头。 */
    private static final byte[] MLKEM768_PKCS8_EXPANDED = new byte[]{
        0x30, (byte) 0x82, 0x09, 0x78, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09,
        0x60, (byte) 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02,
        0x04, (byte) 0x82, 0x09, 0x64, 0x04, (byte) 0x82, 0x09, 0x60
    };

    /** ML-KEM-1024 RFC 9881 展开私钥 PKCS#8 26 字节嵌套 OCTET STRING 头。 */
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

    private PqcJcaBridge() {
    }

    static String activeBackend() {
        return "JCA-JDK25";
    }

    static KemEncapsulation tryEncapsulateRandom(MlKemVariant variant, byte[] publicKey) {
        String alg = variant == MlKemVariant.ML_KEM_768 ? "ML-KEM-768" : "ML-KEM-1024";
        byte[] prefix = variant == MlKemVariant.ML_KEM_768 ? MLKEM768_SPKI : MLKEM1024_SPKI;
        byte[] spki = Bytes.concat(prefix, publicKey);
        try {
            KeyFactory kf = KeyFactory.getInstance(alg);
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spki));
            KEM kem = KEM.getInstance("ML-KEM");
            KEM.Encapsulated enc = kem.newEncapsulator(pub, GmSecurityContexts.defaults().secureRandom()).encapsulate();
            SecretKey key = enc.key();
            byte[] ss = key.getEncoded();
            try {
                key.destroy();
            } catch (DestroyFailedException ignored) {
                // SunJCE SecretKeySpec 不一定实现可销毁存储
            }
            return new KemEncapsulation(enc.encapsulation(), ss);
        } catch (NoSuchAlgorithmException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 密钥封装失败，请检查公钥编码合法性",
                variant.name() + " encapsulation failed"), ex);
        }
    }

    static byte[] tryDecapsulate(MlKemVariant variant, byte[] secretKey, byte[] ciphertext) {
        String alg = variant == MlKemVariant.ML_KEM_768 ? "ML-KEM-768" : "ML-KEM-1024";
        byte[] prefix = variant == MlKemVariant.ML_KEM_768 ? MLKEM768_PKCS8_EXPANDED : MLKEM1024_PKCS8_EXPANDED;
        byte[] pkcs8 = Bytes.concat(prefix, secretKey);
        try {
            KeyFactory kf = KeyFactory.getInstance(alg);
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            KEM kem = KEM.getInstance("ML-KEM");
            SecretKey key = kem.newDecapsulator(priv).decapsulate(ciphertext);
            byte[] ss = key.getEncoded();
            try {
                key.destroy();
            } catch (DestroyFailedException ignored) {
                // ignore
            }
            return ss;
        } catch (NoSuchAlgorithmException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 解封装失败",
                variant.name() + " decapsulation failed"), ex);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }

    static byte[] trySignHedgedNoContext(MlDsaVariant variant, byte[] secretKey, byte[] message) {
        String alg = variant == MlDsaVariant.ML_DSA_65 ? "ML-DSA-65" : "ML-DSA-87";
        byte[] prefix = variant == MlDsaVariant.ML_DSA_65 ? MLDSA65_PKCS8_EXPANDED : MLDSA87_PKCS8_EXPANDED;
        byte[] pkcs8 = Bytes.concat(prefix, secretKey);
        try {
            KeyFactory kf = KeyFactory.getInstance(alg);
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            Signature signer = Signature.getInstance(alg);
            signer.initSign(priv, GmSecurityContexts.defaults().secureRandom());
            signer.update(message);
            return signer.sign();
        } catch (NoSuchAlgorithmException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                variant.name() + " 签名失败",
                variant.name() + " signing failed"), ex);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }

    static Boolean tryVerifyNoContext(MlDsaVariant variant, byte[] publicKey, byte[] message, byte[] signature) {
        String alg = variant == MlDsaVariant.ML_DSA_65 ? "ML-DSA-65" : "ML-DSA-87";
        byte[] prefix = variant == MlDsaVariant.ML_DSA_65 ? MLDSA65_SPKI : MLDSA87_SPKI;
        byte[] spki = Bytes.concat(prefix, publicKey);
        try {
            KeyFactory kf = KeyFactory.getInstance(alg);
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spki));
            Signature verifier = Signature.getInstance(alg);
            verifier.initVerify(pub);
            verifier.update(message);
            return Boolean.valueOf(verifier.verify(signature));
        } catch (NoSuchAlgorithmException ignored) {
            return null;
        } catch (GeneralSecurityException ex) {
            return Boolean.FALSE;
        }
    }
}
