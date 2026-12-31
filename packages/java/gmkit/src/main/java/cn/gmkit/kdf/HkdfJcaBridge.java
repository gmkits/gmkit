package cn.gmkit.kdf;

/**
 * Java 8~24 基线 HKDF 桥接占位层（返回 {@code null} 以使用 {@link Hkdf} 内置 HMAC 实现）。
 * 在 JDK 25+ 运行时由 {@code META-INF/versions/25} 的 JCA {@code javax.crypto.KDF} 实现覆盖。
 */
final class HkdfJcaBridge {

    private HkdfJcaBridge() {
    }

    static String activeBackend() {
        return "BC-JDK8";
    }

    static byte[] tryExtract(HkdfHash hash, byte[] ikm, byte[] effectiveSalt) {
        return null;
    }

    static byte[] tryExpand(HkdfHash hash, byte[] prk, byte[] safeInfo, int length) {
        return null;
    }

    static byte[] tryDerive(HkdfHash hash, byte[] ikm, byte[] effectiveSalt, byte[] safeInfo, int length) {
        return null;
    }
}
