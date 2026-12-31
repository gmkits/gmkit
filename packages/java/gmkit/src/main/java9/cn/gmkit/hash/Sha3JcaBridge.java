package cn.gmkit.hash;

import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * JDK 9+ Multi-Release SHA-3 桥接实现：优先调用 JVM JCA 原生 {@code SHA3-256/384/512}。
 */
final class Sha3JcaBridge {

    private Sha3JcaBridge() {
    }

    static String activeBackend() {
        return "JCA-JDK9";
    }

    static byte[] sha3(String jcaName, int bitLength, byte[] data) {
        try {
            return MessageDigest.getInstance(jcaName).digest(data);
        } catch (NoSuchAlgorithmException ignored) {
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
