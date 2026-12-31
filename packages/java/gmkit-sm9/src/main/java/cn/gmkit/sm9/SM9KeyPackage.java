package cn.gmkit.sm9;

import java.io.IOException;
import java.util.Arrays;
import cn.gmkit.sm9.SM9PurePrimitives.DerReader;

/** KEM 的 DER 编解码。完整 SM9KeyPackage 含明文密钥，只能在受保护的本地环境中使用。 */
public final class SM9KeyPackage {
    private SM9KeyPackage() {}

    /**
     * 把裸点转换为 SM9KeyBlob1。
     * @param raw 33 或 65 字节的密文点
     * @return DER BIT STRING
     * @throws SM9Exception 点编码无效
     */
    public static byte[] toDer(byte[] raw) {
        SM9V2.point(raw);
        return SM9PurePrimitives.derBitOctets(raw);
    }

    /**
     * 提取 SM9KeyBlob1 中的密文点。
     * @param der DER BIT STRING
     * @return 供解封使用的裸点
     * @throws SM9Exception DER 或点编码无效
     */
    public static byte[] fromDer(byte[] der) {
        SM9Checks.requireNonEmpty(der, "der");
        try {
            DerReader reader = new DerReader(der, 0, der.length);
            byte[] point = reader.readBitOctets();
            if (!reader.isAtEnd()) throw new IOException("Trailing data");
            SM9V2.point(point);
            return point;
        } catch (IOException ex) {
            throw new SM9Exception("Invalid SM9KeyBlob1", ex);
        }
    }

    /**
     * 编码本地归档，调用方须在使用完毕后清除返回值。
     * @param result 尚未关闭的封装结果
     * @return 包含明文密钥与密文点的完整 DER 包
     * @throws SM9Exception 参数为空或结果已关闭
     */
    public static byte[] encode(Sm9KemEncapsulation result) {
        byte[] key = SM9Checks.requireNonNull(result, "result").keyBytes();
        byte[] encoded = SM9PurePrimitives.derOctetString(key);
        try {
            return SM9PurePrimitives.derSeq(encoded, result.ciphertextDer());
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(encoded, (byte) 0);
        }
    }

    /**
     * 解析受保护的本地归档，调用方保留对输入的清除责任。
     * @param der 完整 SM9KeyPackage
     * @return 需要关闭的密钥与密文点
     * @throws SM9Exception 格式或密钥长度无效
     */
    public static Sm9KemEncapsulation decode(byte[] der) {
        SM9Checks.requireNonEmpty(der, "der");
        byte[] key = null;
        try {
            DerReader top = new DerReader(der, 0, der.length);
            DerReader seq = top.readSequence();
            key = seq.readOctetString(SM9.MAX_DERIVED_KEY_BYTES);
            byte[] point = seq.readBitOctets();
            if (!seq.isAtEnd() || !top.isAtEnd()) throw new IOException("Trailing data");
            return new Sm9KemEncapsulation(point, key);
        } catch (IOException ex) {
            throw new SM9Exception("Invalid SM9KeyPackage", ex);
        } finally {
            if (key != null) Arrays.fill(key, (byte) 0);
        }
    }
}
