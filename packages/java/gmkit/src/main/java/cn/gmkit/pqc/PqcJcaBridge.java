package cn.gmkit.pqc;

/**
 * Java 8~24 基线 ML-KEM / ML-DSA 桥接占位层（返回 {@code null} 以使用 BouncyCastle FIPS 203/204 实现）。
 * 在 JDK 25+ 运行时由 {@code META-INF/versions/25} 的 JCA {@code javax.crypto.KEM} 与 {@code Signature} 实现覆盖。
 */
final class PqcJcaBridge {

    private PqcJcaBridge() {
    }

    /**
     * 返回当前激活的 Multi-Release 后端标识（供打包 JAR 运行时诊断与集成测试校验）。
     *
     * @return 当前激活的后端标识字符串
     */
    static String activeBackend() {
        return "BC-JDK8";
    }

    /**
     * 尝试通过 JCA 执行随机化 ML-KEM 封装；JCA 不可用时返回 {@code null} 回退 BouncyCastle。
     *
     * @param variant   ML-KEM 参数集
     * @param publicKey 封装公钥字节
     * @return 封装密文与共享密钥，或 {@code null} 表示回退 BouncyCastle
     */
    static KemEncapsulation tryEncapsulateRandom(MlKemVariant variant, byte[] publicKey) {
        return null;
    }

    /**
     * 尝试通过 JCA 执行 ML-KEM 解封装；JCA 不可用时返回 {@code null} 回退 BouncyCastle。
     *
     * @param variant    ML-KEM 参数集
     * @param secretKey  解封装私钥字节
     * @param ciphertext 待解封装密文字节
     * @return 32 字节共享密钥，或 {@code null} 表示回退 BouncyCastle
     */
    static byte[] tryDecapsulate(MlKemVariant variant, byte[] secretKey, byte[] ciphertext) {
        return null;
    }

    /**
     * 尝试通过 JCA 执行无上下文对冲 ML-DSA 签名；JCA 不可用时返回 {@code null} 回退 BouncyCastle。
     *
     * @param variant   ML-DSA 参数集
     * @param secretKey 展开私钥字节
     * @param message   待签名消息字节
     * @return 签名字节，或 {@code null} 表示回退 BouncyCastle
     */
    static byte[] trySignHedgedNoContext(MlDsaVariant variant, byte[] secretKey, byte[] message) {
        return null;
    }

    /**
     * 尝试通过 JCA 执行无上下文 ML-DSA 验签；JCA 不可用时返回 {@code null} 回退 BouncyCastle。
     *
     * @param variant   ML-DSA 参数集
     * @param publicKey 公钥字节
     * @param message   原始消息字节
     * @param signature 签名字节
     * @return 验签结果布尔值，或 {@code null} 表示回退 BouncyCastle
     */
    static Boolean tryVerifyNoContext(MlDsaVariant variant, byte[] publicKey, byte[] message, byte[] signature) {
        return null;
    }
}
