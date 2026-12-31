package cn.gmkit.hash;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.HexCodec;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

import java.security.MessageDigest;

/**
 * FIPS 202 SHA-3（SHA3-256 / SHA3-384 / SHA3-512）、可扩展输出函数（SHAKE128 / SHAKE256）与 HMAC-SHA3 工具类。
 * <p>
 * 在 JDK 9+ 环境优先委托 JVM 原生 {@code SHA3-*} {@link MessageDigest}，在 Java 8 环境自动回退至 BouncyCastle {@link SHA3Digest}。
 */
public final class Sha3 {

    private Sha3() {
    }

    /**
     * 计算 32 字节 FIPS 202 SHA3-256 摘要。
     *
     * @param data 输入原始字节
     * @return 32 字节 SHA3-256 摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static byte[] sha3_256(byte[] data) {
        return sha3("SHA3-256", 256, data);
    }

    /**
     * 计算 SHA3-256 小写十六进制摘要。
     *
     * @param data 输入原始字节
     * @return 64 字符小写十六进制摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static String sha3_256Hex(byte[] data) {
        return HexCodec.encode(sha3_256(data));
    }

    /**
     * 计算 48 字节 FIPS 202 SHA3-384 摘要。
     *
     * @param data 输入原始字节
     * @return 48 字节 SHA3-384 摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static byte[] sha3_384(byte[] data) {
        return sha3("SHA3-384", 384, data);
    }

    /**
     * 计算 SHA3-384 小写十六进制摘要。
     *
     * @param data 输入原始字节
     * @return 96 字符小写十六进制摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static String sha3_384Hex(byte[] data) {
        return HexCodec.encode(sha3_384(data));
    }

    /**
     * 计算 64 字节 FIPS 202 SHA3-512 摘要。
     *
     * @param data 输入原始字节
     * @return 64 字节 SHA3-512 摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static byte[] sha3_512(byte[] data) {
        return sha3("SHA3-512", 512, data);
    }

    /**
     * 计算 SHA3-512 小写十六进制摘要。
     *
     * @param data 输入原始字节
     * @return 128 字符小写十六进制摘要
     * @throws GmkitException {@code data} 为 {@code null} 时抛出
     */
    public static String sha3_512Hex(byte[] data) {
        return HexCodec.encode(sha3_512(data));
    }

    /**
     * 计算 FIPS 202 SHAKE128 可扩展输出（XOF）。
     *
     * @param data         输入原始字节
     * @param outputLength 输出字节数（范围 {@code 1..65536}）
     * @return 指定长度的 SHAKE128 输出字节
     * @throws GmkitException {@code data} 为空或 {@code outputLength} 越界时抛出
     */
    public static byte[] shake128(byte[] data, int outputLength) {
        return shake(128, data, outputLength);
    }

    /**
     * 计算 FIPS 202 SHAKE256 可扩展输出（XOF）。
     *
     * @param data         输入原始字节
     * @param outputLength 输出字节数（范围 {@code 1..65536}）
     * @return 指定长度的 SHAKE256 输出字节
     * @throws GmkitException {@code data} 为空或 {@code outputLength} 越界时抛出
     */
    public static byte[] shake256(byte[] data, int outputLength) {
        return shake(256, data, outputLength);
    }

    /**
     * 计算 32 字节 HMAC-SHA3-256。
     *
     * @param key  HMAC 密钥字节
     * @param data 待认证消息字节
     * @return 32 字节 MAC
     * @throws GmkitException {@code key} 或 {@code data} 为 {@code null} 时抛出
     */
    public static byte[] hmacSha3_256(byte[] key, byte[] data) {
        return hmacSha3(256, key, data);
    }

    /**
     * 计算 48 字节 HMAC-SHA3-384。
     *
     * @param key  HMAC 密钥字节
     * @param data 待认证消息字节
     * @return 48 字节 MAC
     * @throws GmkitException {@code key} 或 {@code data} 为 {@code null} 时抛出
     */
    public static byte[] hmacSha3_384(byte[] key, byte[] data) {
        return hmacSha3(384, key, data);
    }

    /**
     * 计算 64 字节 HMAC-SHA3-512。
     *
     * @param key  HMAC 密钥字节
     * @param data 待认证消息字节
     * @return 64 字节 MAC
     * @throws GmkitException {@code key} 或 {@code data} 为 {@code null} 时抛出
     */
    public static byte[] hmacSha3_512(byte[] key, byte[] data) {
        return hmacSha3(512, key, data);
    }

    private static byte[] sha3(String jcaName, int bitLength, byte[] data) {
        Bytes.requireNonNull(data, jcaName + " input");
        try {
            return MessageDigest.getInstance(jcaName).digest(data);
        } catch (Exception ignored) {
            SHA3Digest digest = new SHA3Digest(bitLength);
            digest.update(data, 0, data.length);
            byte[] out = new byte[digest.getDigestSize()];
            digest.doFinal(out, 0);
            return out;
        }
    }

    private static byte[] shake(int bitStrength, byte[] data, int outputLength) {
        String label = "SHAKE" + bitStrength;
        Bytes.requireNonNull(data, label + " input");
        if (outputLength < 1 || outputLength > 65536) {
            throw new GmkitException(Messages.bilingual(
                label + " 输出长度必须在 1..65536 字节之间，实际为 " + outputLength,
                "Invalid " + label + " outputLength: expected 1..65536, got " + outputLength));
        }
        SHAKEDigest shake = new SHAKEDigest(bitStrength);
        shake.update(data, 0, data.length);
        byte[] out = new byte[outputLength];
        shake.doFinal(out, 0, outputLength);
        return out;
    }

    private static byte[] hmacSha3(int bitLength, byte[] key, byte[] data) {
        String label = "HMAC-SHA3-" + bitLength;
        Bytes.requireNonNull(key, label + " key");
        Bytes.requireNonNull(data, label + " data");
        HMac hmac = new HMac(new SHA3Digest(bitLength));
        hmac.init(new KeyParameter(key));
        hmac.update(data, 0, data.length);
        byte[] out = new byte[hmac.getMacSize()];
        hmac.doFinal(out, 0);
        return out;
    }
}
