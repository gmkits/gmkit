package cn.gmkit.pqc;

import cn.gmkit.core.Bytes;

/**
 * KEM（密钥封装机制）不可变输出值对象，保存封装密文与派生的共享密钥。
 */
public final class KemEncapsulation {

    private final byte[] ciphertext;
    private final byte[] sharedSecret;

    /**
     * 构造不可变 KEM 封装输出（内部防御性克隆输入数组）。
     *
     * @param ciphertext   发送给接收方的封装密文字节
     * @param sharedSecret 派生的共享密钥字节
     */
    public KemEncapsulation(byte[] ciphertext, byte[] sharedSecret) {
        this.ciphertext = Bytes.clone(Bytes.requireNonEmpty(ciphertext, "KEM ciphertext"));
        this.sharedSecret = Bytes.clone(Bytes.requireNonEmpty(sharedSecret, "KEM sharedSecret"));
    }

    /**
     * 获取封装密文字节副本。
     *
     * @return 封装密文字节数组副本
     */
    public byte[] ciphertext() {
        return Bytes.clone(ciphertext);
    }

    /**
     * 获取共享密钥字节副本。
     *
     * @return 共享密钥字节数组副本
     */
    public byte[] sharedSecret() {
        return Bytes.clone(sharedSecret);
    }
}
