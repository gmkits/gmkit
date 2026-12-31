package cn.gmkit.kdf;

import javax.crypto.KDF;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;

/**
 * JDK 25+ Multi-Release HKDF 桥接实现（JEP 510 JVM 原生 {@link KDF} API，覆盖 SHA-256/384/512，
 * 若受限 Provider 抛出 {@link java.security.ProviderException} 等异常则返回 {@code null} 无缝回退 BouncyCastle）。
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
        return "JCA-JDK25";
    }

    private static String jcaAlgorithm(HkdfHash hash) {
        switch (hash) {
            case SHA256:
                return "HKDF-SHA256";
            case SHA384:
                return "HKDF-SHA384";
            case SHA512:
                return "HKDF-SHA512";
            default:
                return null;
        }
    }

    static byte[] tryExtract(HkdfHash hash, byte[] ikm, byte[] effectiveSalt) {
        String alg = jcaAlgorithm(hash);
        if (alg == null || ikm.length == 0) {
            return null;
        }
        try {
            KDF kdf = KDF.getInstance(alg);
            return kdf.deriveData(
                HKDFParameterSpec.ofExtract().addIKM(ikm).addSalt(effectiveSalt).extractOnly());
        } catch (GeneralSecurityException | RuntimeException ignored) {
            return null;
        }
    }

    static byte[] tryExpand(HkdfHash hash, byte[] prk, byte[] safeInfo, int length) {
        String alg = jcaAlgorithm(hash);
        if (alg == null) {
            return null;
        }
        try {
            KDF kdf = KDF.getInstance(alg);
            return kdf.deriveData(
                HKDFParameterSpec.expandOnly(new SecretKeySpec(prk, "Generic"), safeInfo, length));
        } catch (GeneralSecurityException | RuntimeException ignored) {
            return null;
        }
    }

    static byte[] tryDerive(HkdfHash hash, byte[] ikm, byte[] effectiveSalt, byte[] safeInfo, int length) {
        String alg = jcaAlgorithm(hash);
        if (alg == null || ikm.length == 0) {
            return null;
        }
        try {
            KDF kdf = KDF.getInstance(alg);
            return kdf.deriveData(
                HKDFParameterSpec.ofExtract()
                    .addIKM(ikm)
                    .addSalt(effectiveSalt)
                    .thenExpand(safeInfo, length));
        } catch (GeneralSecurityException | RuntimeException ignored) {
            return null;
        }
    }
}
