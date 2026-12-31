package cn.gmkit.pqc;

import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;

import javax.crypto.KeyAgreement;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * JDK 11+ Multi-Release X25519 桥接实现（JEP 324 JVM 原生 JCA {@link KeyAgreement}）。
 */
final class X25519JcaBridge {

    /** RFC 8410 X25519 X.509 SubjectPublicKeyInfo 固定 12 字节 ASN.1 DER 头。 */
    private static final byte[] X509_PREFIX = new byte[]{
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00
    };

    /** RFC 8410 X25519 PKCS#8 PrivateKeyInfo 固定 16 字节 ASN.1 DER 头。 */
    private static final byte[] PKCS8_PREFIX = new byte[]{
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20
    };

    private X25519JcaBridge() {
    }

    static String activeBackend() {
        return "JCA-JDK11";
    }

    static byte[] sharedSecret(byte[] secretKey, byte[] peerPublicKey) {
        byte[] pkcs8 = new byte[PKCS8_PREFIX.length + X25519.KEY_LENGTH];
        byte[] spki = new byte[X509_PREFIX.length + X25519.KEY_LENGTH];
        System.arraycopy(PKCS8_PREFIX, 0, pkcs8, 0, PKCS8_PREFIX.length);
        System.arraycopy(secretKey, 0, pkcs8, PKCS8_PREFIX.length, X25519.KEY_LENGTH);
        System.arraycopy(X509_PREFIX, 0, spki, 0, X509_PREFIX.length);
        System.arraycopy(peerPublicKey, 0, spki, X509_PREFIX.length, X25519.KEY_LENGTH);
        // RFC 7748 第 5 节规定解码 u 坐标时必须忽略最高有效比特（bit 255）。
        spki[spki.length - 1] &= 0x7f;
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");
            PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spki));
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(priv);
            ka.doPhase(pub, true);
            byte[] shared = ka.generateSecret();
            requireNonZero(shared);
            return shared;
        } catch (GmkitException ex) {
            throw ex;
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                "X25519 对端公钥为低阶点或格式非法",
                "Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret"), ex);
        } finally {
            Arrays.fill(pkcs8, (byte) 0);
        }
    }

    static void requireNonZero(byte[] shared) {
        int acc = 0;
        for (byte b : shared) {
            acc |= (b & 0xff);
        }
        if (acc == 0) {
            throw new GmkitException(Messages.bilingual(
                "X25519 对端公钥为低阶点，产生全零共享密钥",
                "Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret"));
        }
    }
}
