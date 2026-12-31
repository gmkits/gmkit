package cn.gmkit.aead;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * Java 8 基线 ChaCha20-Poly1305 桥接实现（BouncyCastle 回退层）。
 * 在 JDK 11+ 运行时由 {@code META-INF/versions/11} 的 JCA 原生实现覆盖。
 */
final class ChaCha20JcaBridge {

    private ChaCha20JcaBridge() {
    }

    static String activeBackend() {
        return "BC-JDK8";
    }

    static byte[] process(boolean forEncryption, byte[] key, byte[] nonce, byte[] input, byte[] aad) {
        try {
            org.bouncycastle.crypto.modes.ChaCha20Poly1305 cipher =
                new org.bouncycastle.crypto.modes.ChaCha20Poly1305();
            byte[] cleanAad = (aad != null && aad.length > 0) ? aad : null;
            cipher.init(forEncryption,
                new AEADParameters(new KeyParameter(key), ChaCha20Poly1305.TAG_LENGTH * 8, nonce, cleanAad));
            byte[] out = new byte[cipher.getOutputSize(input.length)];
            int len = cipher.processBytes(input, 0, input.length, out, 0);
            len += cipher.doFinal(out, len);
            return len == out.length ? out : Bytes.copyOfRange(out, 0, len);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                "ChaCha20-Poly1305 认证标签校验失败",
                "ChaCha20-Poly1305 authentication failed"), ex);
        }
    }
}
