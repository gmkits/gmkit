package cn.gmkit.pqc;

import cn.gmkit.core.Bytes;

/**
 * 原始字节编码的不可变非对称密钥对值对象，供 X25519、ML-KEM、ML-DSA 与混合 KEM 统一返回。
 */
public final class ByteKeyPair {

    private final byte[] publicKey;
    private final byte[] secretKey;

    /**
     * 构造不可变字节密钥对（内部防御性克隆输入数组）。
     *
     * @param publicKey 原始公钥字节数组
     * @param secretKey 原始私钥字节数组
     */
    public ByteKeyPair(byte[] publicKey, byte[] secretKey) {
        this.publicKey = Bytes.clone(Bytes.requireNonEmpty(publicKey, "publicKey"));
        this.secretKey = Bytes.clone(Bytes.requireNonEmpty(secretKey, "secretKey"));
    }

    /**
     * 获取原始公钥字节副本。
     *
     * @return 公钥字节数组副本
     */
    public byte[] publicKey() {
        return Bytes.clone(publicKey);
    }

    /**
     * 获取原始私钥字节副本。
     *
     * @return 私钥字节数组副本
     */
    public byte[] secretKey() {
        return Bytes.clone(secretKey);
    }
}
