package cn.gmkit.hash;

import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * JDK 21+ Multi-Release SHA-3 桥接实现：优先调用具备 ARMv8.2-SHA3 / AVX-512 硬件内联的 JVM JCA {@code SHA3-256/384/512}，
 * JCA Provider 不可用或抛出 {@link RuntimeException}（如 {@link java.security.ProviderException}）时无缝回退 BouncyCastle。
 */
final class Sha3JcaBridge {

    private Sha3JcaBridge() {
    }

    /**
     * 返回当前激活的 Multi-Release 后端标识（供打包 JAR 运行时诊断与集成测试校验）。
     *
     * @return 当前激活的后端标识字符串
     */
    static String activeBackend() {
        return "JCA-JDK21";
    }

    static byte[] sha3(String jcaName, int bitLength, byte[] data) {
        try {
            return MessageDigest.getInstance(jcaName).digest(data);
        } catch (NoSuchAlgorithmException | RuntimeException ignored) {
            SHA3Digest digest = new SHA3Digest(bitLength);
            digest.update(data, 0, data.length);
            byte[] out = new byte[digest.getDigestSize()];
            digest.doFinal(out, 0);
            return out;
        }
    }

    static byte[] hmacSha3(int bitLength, byte[] key, byte[] data) {
        HMac hmac = new HMac(new SHA3Digest(bitLength));
        hmac.init(new KeyParameter(key));
        hmac.update(data, 0, data.length);
        byte[] out = new byte[hmac.getMacSize()];
        hmac.doFinal(out, 0);
        return out;
    }
}
