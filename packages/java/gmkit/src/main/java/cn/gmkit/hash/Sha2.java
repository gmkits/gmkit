package cn.gmkit.hash;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.HexCodec;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;

/**
 * FIPS 180-4 SHA-2（SHA-256 / SHA-384 / SHA-512）摘要与 HMAC 工具类。
 * <p>
 * 优先委托 JVM 原生 {@link MessageDigest} 与 {@link Mac} 以利用 HotSpot SHA 硬件加速；
 * 当传入零长度 HMAC 密钥时无缝回退至 BouncyCastle RFC 2104 实现。
 */
public final class Sha2 {

    private Sha2() {
    }

    /**
     * 计算 32 字节 SHA-256 摘要。
     *
     * @param data 输入原始字节
     * @return 32 字节 SHA-256 摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static byte[] sha256(byte[] data) {
        return digestJca("SHA-256", data);
    }

    /**
     * 计算 SHA-256 小写十六进制摘要。
     *
     * @param data 输入原始字节
     * @return 64 字符小写十六进制摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static String sha256Hex(byte[] data) {
        return HexCodec.encode(sha256(data));
    }

    /**
     * 计算 48 字节 SHA-384 摘要。
     *
     * @param data 输入原始字节
     * @return 48 字节 SHA-384 摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static byte[] sha384(byte[] data) {
        return digestJca("SHA-384", data);
    }

    /**
     * 计算 SHA-384 小写十六进制摘要。
     *
     * @param data 输入原始字节
     * @return 96 字符小写十六进制摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static String sha384Hex(byte[] data) {
        return HexCodec.encode(sha384(data));
    }

    /**
     * 计算 64 字节 SHA-512 摘要。
     *
     * @param data 输入原始字节
     * @return 64 字节 SHA-512 摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static byte[] sha512(byte[] data) {
        return digestJca("SHA-512", data);
    }

    /**
     * 计算 SHA-512 小写十六进制摘要。
     *
     * @param data 输入原始字节
     * @return 128 字符小写十六进制摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static String sha512Hex(byte[] data) {
        return HexCodec.encode(sha512(data));
    }

    /**
     * 计算 32 字节 HMAC-SHA-256。
     *
     * @param key  HMAC 密钥字节
     * @param data 待认证消息字节
     * @return 32 字节 MAC
     * @throws GmkitException {@code key} 或 {@code data} 为 {@code null} 时抛出
     */
    public static byte[] hmacSha256(byte[] key, byte[] data) {
        return hmac("HmacSHA256", new SHA256Digest(), key, data);
    }

    /**
     * 计算 48 字节 HMAC-SHA-384。
     *
     * @param key  HMAC 密钥字节
     * @param data 待认证消息字节
     * @return 48 字节 MAC
     * @throws GmkitException {@code key} 或 {@code data} 为 {@code null} 时抛出
     */
    public static byte[] hmacSha384(byte[] key, byte[] data) {
        return hmac("HmacSHA384", new SHA384Digest(), key, data);
    }

    /**
     * 计算 64 字节 HMAC-SHA-512。
     *
     * @param key  HMAC 密钥字节
     * @param data 待认证消息字节
     * @return 64 字节 MAC
     * @throws GmkitException {@code key} 或 {@code data} 为 {@code null} 时抛出
     */
    public static byte[] hmacSha512(byte[] key, byte[] data) {
        return hmac("HmacSHA512", new SHA512Digest(), key, data);
    }

    private static byte[] digestJca(String algorithm, byte[] data) {
        Bytes.requireNonNull(data, algorithm + " input");
        try {
            return MessageDigest.getInstance(algorithm).digest(data);
        } catch (Exception ex) {
            throw new GmkitException(Messages.bilingual(
                algorithm + " 摘要计算失败",
                algorithm + " digest failed"), ex);
        }
    }

    private static byte[] hmac(String jcaName, Digest fallbackDigest, byte[] key, byte[] data) {
        Bytes.requireNonNull(key, jcaName + " key");
        Bytes.requireNonNull(data, jcaName + " data");
        if (key.length > 0) {
            try {
                Mac mac = Mac.getInstance(jcaName);
                mac.init(new SecretKeySpec(key, jcaName));
                return mac.doFinal(data);
            } catch (Exception ignored) {
                // 回退至 BouncyCastle HMac
            }
        }
        HMac hmac = new HMac(fallbackDigest);
        hmac.init(new KeyParameter(key));
        hmac.update(data, 0, data.length);
        byte[] out = new byte[hmac.getMacSize()];
        hmac.doFinal(out, 0);
        return out;
    }
}
