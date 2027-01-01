package cn.gmkit.sm9;

import java.util.Arrays;

/** 一次封装结果。只发送密文点，使用后关闭，并由调用方清除取出的密钥副本。 */
public final class Sm9KemEncapsulation implements AutoCloseable {
    private final byte[] ciphertext;
    private byte[] key;

    Sm9KemEncapsulation(byte[] point, byte[] secret) {
        this(point, secret, false);
    }

    Sm9KemEncapsulation(byte[] point, byte[] secret, boolean trustedBackendOutput) {
        if (trustedBackendOutput) {
            SM9V2.pointShape(point);
        } else {
            SM9V2.point(point);
        }
        SM9V2.length(secret.length);
        ciphertext = point.clone();
        key = secret.clone();
    }

    /**
     * 取出本地密钥。
     * @return 密钥的独立副本
     * @throws SM9Exception 结果已经关闭
     */
    public synchronized byte[] keyBytes() {
        if (key == null) throw new SM9Exception("KEM result closed");
        return key.clone();
    }

    /**
     * 取出用于传输的裸点。
     * @return 未压缩 65 字节或压缩 33 字节的密文点副本
     */
    public byte[] ciphertextBytes() { return ciphertext.clone(); }

    /**
     * 显式编码为 SM9KeyBlob1。
     * @return 只包含密文点的 DER BIT STRING
     */
    public byte[] ciphertextDer() { return SM9Der.derBitOctets(ciphertext); }

    /** 擦除本地密钥，可重复调用。 */
    @Override
    public synchronized void close() {
        if (key != null) Arrays.fill(key, (byte) 0);
        key = null;
    }
}
