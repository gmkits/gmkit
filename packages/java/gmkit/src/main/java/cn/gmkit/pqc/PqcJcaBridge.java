package cn.gmkit.pqc;

/**
 * Java 8~24 基线 ML-KEM / ML-DSA 桥接占位层（返回 {@code null} 以使用 BouncyCastle FIPS 203/204 实现）。
 * 在 JDK 25+ 运行时由 {@code META-INF/versions/25} 的 JCA {@code javax.crypto.KEM} 与 {@code Signature} 实现覆盖。
 */
final class PqcJcaBridge {

    private PqcJcaBridge() {
    }

    static String activeBackend() {
        return "BC-JDK8";
    }

    static KemEncapsulation tryEncapsulateRandom(MlKemVariant variant, byte[] publicKey) {
        return null;
    }

    static byte[] tryDecapsulate(MlKemVariant variant, byte[] secretKey, byte[] ciphertext) {
        return null;
    }

    static byte[] trySignHedgedNoContext(MlDsaVariant variant, byte[] secretKey, byte[] message) {
        return null;
    }

    static Boolean tryVerifyNoContext(MlDsaVariant variant, byte[] publicKey, byte[] message, byte[] signature) {
        return null;
    }
}
