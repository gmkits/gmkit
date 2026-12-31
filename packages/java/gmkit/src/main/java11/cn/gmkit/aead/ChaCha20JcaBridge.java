package cn.gmkit.aead;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.Checks;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.ProviderException;

/**
 * JDK 11+ Multi-Release ChaCha20-Poly1305 桥接实现（JEP 329 JVM 原生 JCA {@link Cipher}，受限 JCA 环境自动回退 BouncyCastle）。
 */
final class ChaCha20JcaBridge {

    private static final String JCA_TRANSFORM = "ChaCha20-Poly1305";
    private static final String KEY_ALGORITHM = "ChaCha20";

    private ChaCha20JcaBridge() {
    }

    /**
     * 返回当前激活的 Multi-Release 后端标识（供打包 JAR 运行时诊断与集成测试校验）。
     *
     * @return 当前激活的后端标识字符串
     */
    static String activeBackend() {
        return "JCA-JDK11";
    }

    static byte[] process(boolean forEncryption, byte[] key, byte[] nonce, byte[] input, byte[] aad) {
        try {
            Cipher cipher = Cipher.getInstance(JCA_TRANSFORM);
            SecretKeySpec keySpec = new SecretKeySpec(key, KEY_ALGORITHM);
            IvParameterSpec ivSpec = new IvParameterSpec(nonce);
            cipher.init(forEncryption ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE, keySpec, ivSpec);
            if (Checks.hasBytes(aad)) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(input);
        } catch (NoSuchAlgorithmException | NoSuchPaddingException | ProviderException ignored) {
            return processWithBc(forEncryption, key, nonce, input, aad);
        } catch (GeneralSecurityException ex) {
            throw failure(forEncryption, ex);
        }
    }

    private static byte[] processWithBc(boolean forEncryption, byte[] key, byte[] nonce, byte[] input, byte[] aad) {
        try {
            org.bouncycastle.crypto.modes.ChaCha20Poly1305 cipher =
                new org.bouncycastle.crypto.modes.ChaCha20Poly1305();
            byte[] cleanAad = Checks.hasBytes(aad) ? aad : null;
            cipher.init(forEncryption,
                new AEADParameters(new KeyParameter(key), ChaCha20Poly1305.TAG_LENGTH * 8, nonce, cleanAad));
            byte[] out = new byte[cipher.getOutputSize(input.length)];
            int len = cipher.processBytes(input, 0, input.length, out, 0);
            len += cipher.doFinal(out, len);
            return len == out.length ? out : Bytes.copyOfRange(out, 0, len);
        } catch (Exception ex) {
            throw failure(forEncryption, ex);
        }
    }

    private static GmkitException failure(boolean forEncryption, Exception ex) {
        if (forEncryption) {
            return new GmkitException(Messages.bilingual(
                "ChaCha20-Poly1305 加密失败",
                "ChaCha20-Poly1305 encryption failed"), ex);
        }
        return new GmkitException(Messages.bilingual(
            "ChaCha20-Poly1305 认证标签校验失败",
            "ChaCha20-Poly1305 authentication failed"), ex);
    }
}
