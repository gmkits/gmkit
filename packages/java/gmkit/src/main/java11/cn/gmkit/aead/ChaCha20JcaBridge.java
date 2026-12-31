package cn.gmkit.aead;

import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * JDK 11+ Multi-Release ChaCha20-Poly1305 桥接实现（JEP 329 JVM 原生 JCA {@link Cipher}）。
 */
final class ChaCha20JcaBridge {

    private static final String JCA_TRANSFORM = "ChaCha20-Poly1305";
    private static final String KEY_ALGORITHM = "ChaCha20";

    private ChaCha20JcaBridge() {
    }

    static String activeBackend() {
        return "JCA-JDK11";
    }

    static byte[] process(boolean forEncryption, byte[] key, byte[] nonce, byte[] input, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance(JCA_TRANSFORM);
            SecretKeySpec keySpec = new SecretKeySpec(key, KEY_ALGORITHM);
            IvParameterSpec ivSpec = new IvParameterSpec(nonce);
            cipher.init(forEncryption ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, keySpec, ivSpec);
            if (aad != null && aad.length > 0) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(input);
        } catch (GeneralSecurityException ex) {
            throw new GmkitException(Messages.bilingual(
                "ChaCha20-Poly1305 认证标签校验失败",
                "ChaCha20-Poly1305 authentication failed"), ex);
        }
    }
}
