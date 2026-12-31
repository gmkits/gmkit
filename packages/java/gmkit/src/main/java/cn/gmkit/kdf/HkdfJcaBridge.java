package cn.gmkit.kdf;

/**
 * Java 8~24 基线 HKDF 桥接占位层（返回 {@code null} 以使用 {@link Hkdf} 内置 HMAC 实现）。
 * 在 JDK 25+ 运行时由 {@code META-INF/versions/25} 的 JCA {@code javax.crypto.KDF} 实现覆盖。
 */
final class HkdfJcaBridge {

    private HkdfJcaBridge() {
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
     * 尝试通过 JCA 执行 Extract；不支持或需要回退 BouncyCastle 时返回 {@code null}。
     *
     * @param hash          HKDF 摘要算法
     * @param ikm           输入密钥材料
     * @param effectiveSalt 规范化盐值字节
     * @return 提取出的伪随机密钥，或 {@code null} 表示回退 BouncyCastle
     */
    static byte[] tryExtract(HkdfHash hash, byte[] ikm, byte[] effectiveSalt) {
        return null;
    }

    /**
     * 尝试通过 JCA 执行 Expand；不支持或需要回退 BouncyCastle 时返回 {@code null}。
     *
     * @param hash     HKDF 摘要算法
     * @param prk      伪随机密钥字节
     * @param safeInfo 非空上下文信息字节
     * @param length   期望输出长度（字节）
     * @return 派生密钥字节，或 {@code null} 表示回退 BouncyCastle
     */
    static byte[] tryExpand(HkdfHash hash, byte[] prk, byte[] safeInfo, int length) {
        return null;
    }

    /**
     * 尝试通过 JCA 执行完整 Extract+Expand；不支持或需要回退 BouncyCastle 时返回 {@code null}。
     *
     * @param hash          HKDF 摘要算法
     * @param ikm           输入密钥材料
     * @param effectiveSalt 规范化盐值字节
     * @param safeInfo      非空上下文信息字节
     * @param length        期望输出长度（字节）
     * @return 派生密钥字节，或 {@code null} 表示回退 BouncyCastle
     */
    static byte[] tryDerive(HkdfHash hash, byte[] ikm, byte[] effectiveSalt, byte[] safeInfo, int length) {
        return null;
    }
}
