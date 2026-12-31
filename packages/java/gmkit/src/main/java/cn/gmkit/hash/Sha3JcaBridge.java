package cn.gmkit.hash;

import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

/**
 * Java 8~20 基线 SHA-3 / HMAC-SHA3 桥接实现（BouncyCastle 回退层）。
 * 在 JDK 21+ 与 JDK 25+ 运行时分别由 {@code META-INF/versions/21} 与 {@code META-INF/versions/25} 覆盖。
 */
final class Sha3JcaBridge {

    private Sha3JcaBridge() {
    }

    static String activeBackend() {
        return "BC-JDK8";
    }

    static byte[] sha3(String jcaName, int bitLength, byte[] data) {
        SHA3Digest digest = new SHA3Digest(bitLength);
        digest.update(data, 0, data.length);
        byte[] out = new byte[digest.getDigestSize()];
        digest.doFinal(out, 0);
        return out;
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
