package cn.gmkit.sm9;

/** SM9 加密方案，双方须事先约定 CBC 的 IV 布局。 */
public enum Sm9CipherScheme {
    /** 用派生密钥流逐字节异或。 */
    KDF_STREAM_XOR(0),
    /** 使用 SM4 ECB 与 PKCS#7 填充。 */
    SM4_ECB_PKCS7(1),
    /** 使用固定零 IV，密文省略 IV。 */
    SM4_CBC_ZERO_IV(2),
    /** 使用随机 IV，密文在首块携带并认证 IV。 */
    SM4_CBC_PREFIXED_IV(3);

    final int flag;
    Sm9CipherScheme(int flag) { this.flag = flag; }
}
