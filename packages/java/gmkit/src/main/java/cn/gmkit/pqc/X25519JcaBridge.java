package cn.gmkit.pqc;

import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

/**
 * Java 8 基线 X25519 ECDH 桥接实现（BouncyCastle 回退层）。
 * 在 JDK 11+ 运行时由 {@code META-INF/versions/11} 的 JCA {@code KeyAgreement} 实现覆盖。
 */
final class X25519JcaBridge {

    private X25519JcaBridge() {
    }

    static String activeBackend() {
        return "BC-JDK8";
    }

    static byte[] sharedSecret(byte[] secretKey, byte[] peerPublicKey) {
        try {
            X25519PrivateKeyParameters priv = new X25519PrivateKeyParameters(secretKey, 0);
            X25519PublicKeyParameters pub = new X25519PublicKeyParameters(peerPublicKey, 0);
            byte[] shared = new byte[X25519.KEY_LENGTH];
            priv.generateSecret(pub, shared, 0);
            requireNonZero(shared);
            return shared;
        } catch (GmkitException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                "X25519 对端公钥为低阶点或格式非法",
                "Invalid X25519 peerPublicKey: low-order point produced all-zero shared secret"), ex);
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
