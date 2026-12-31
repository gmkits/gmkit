package cn.gmkit.aead;

import cn.gmkit.core.Bytes;

/**
 * 分离式 AEAD 认证加密结果值对象，独立保存密文字节与 16 字节认证标签。
 */
public final class AeadResult {

    private final byte[] ciphertext;
    private final byte[] tag;

    /**
     * 构造分离式 AEAD 加密结果（内部会防御性克隆字节数组）。
     *
     * @param ciphertext 不含认证标签的密文字节
     * @param tag        16 字节认证标签
     */
    public AeadResult(byte[] ciphertext, byte[] tag) {
        this.ciphertext = Bytes.clone(Bytes.requireNonNull(ciphertext, "AEAD ciphertext"));
        this.tag = Bytes.clone(Bytes.requireLength(tag, AesGcm.TAG_LENGTH, "AEAD tag"));
    }

    /**
     * 获取不含认证标签的密文字节副本。
     *
     * @return 密文字节数组副本
     */
    public byte[] ciphertext() {
        return Bytes.clone(ciphertext);
    }

    /**
     * 获取 16 字节认证标签副本。
     *
     * @return 16 字节认证标签副本
     */
    public byte[] tag() {
        return Bytes.clone(tag);
    }

    /**
     * 拼接为标准合并传输格式 {@code ciphertext || tag(16B)}。
     *
     * @return 合并后的密文与标签字节数组
     */
    public byte[] toCombined() {
        return Bytes.concat(ciphertext, tag);
    }
}
