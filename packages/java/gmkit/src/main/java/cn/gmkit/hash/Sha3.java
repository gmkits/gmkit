package cn.gmkit.hash;

import cn.gmkit.core.Bytes;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.HexCodec;
import cn.gmkit.core.Messages;
import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * FIPS 202 SHA-3（SHA3-256 / SHA3-384 / SHA3-512）、可扩展输出函数（SHAKE128 / SHAKE256）与 HMAC-SHA3 工具类。
 * <p>
 * 通过 Multi-Release JAR 在具备硬件指令内联的 JDK 21+ 委托 JVM 原生 {@code SHA3-*} {@link java.security.MessageDigest}、
 * 在 JDK 25+ 委托原生 {@code HmacSHA3-*} {@link javax.crypto.Mac}；在 JDK 8~20 或受限 JCA 环境下自动使用 BouncyCastle 实现。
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
     * @throws GmkitException {@code data} 为 {@code null} 或 {@code outputLength} 越界时抛出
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
     * @throws GmkitException {@code data} 为 {@code null} 或 {@code outputLength} 越界时抛出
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
        return Sha3JcaBridge.sha3(jcaName, bitLength, data);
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
        return Sha3JcaBridge.hmacSha3(bitLength, key, data);
    }
}
