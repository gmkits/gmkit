package cn.gmkit.hash;

import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * JDK 25+ Multi-Release SHA-3 / HMAC-SHA3 桥接实现：同时委托 JVM JCA 原生 {@link MessageDigest} 与 {@link Mac}。
 */
final class Sha3JcaBridge {

    private static final byte[] ZERO_BYTE_KEY = new byte[1];

    private Sha3JcaBridge() {
    }

    static String activeBackend() {
        return "JCA-JDK25";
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
        String macAlg = "HmacSHA3-" + bitLength;
        try {
            Mac mac = Mac.getInstance(macAlg);
            // HMAC 对短于分组长度的密钥右补 0 至分组大小，1 字节 0x00 与空密钥在 RFC 2104 下严格等价。
            byte[] effectiveKey = key.length == 0 ? ZERO_BYTE_KEY : key;
            mac.init(new SecretKeySpec(effectiveKey, macAlg));
            return mac.doFinal(data);
        } catch (GeneralSecurityException ignored) {
            HMac hmac = new HMac(new SHA3Digest(bitLength));
            hmac.init(new KeyParameter(key));
            hmac.update(data, 0, data.length);
            byte[] out = new byte[hmac.getMacSize()];
            hmac.doFinal(out, 0);
            return out;
        }
    }
}
