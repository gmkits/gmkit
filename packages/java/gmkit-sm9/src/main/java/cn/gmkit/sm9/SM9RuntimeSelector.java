package cn.gmkit.sm9;

import java.lang.reflect.Method;
import java.util.Locale;

/**
 * Java 8~21 基线 SM9 后端选择器。
 * <p>
 * 在打包为 Multi-Release JAR 并运行于 JDK 22+ 时，本类由 {@code META-INF/versions/22} 中的
 * Panama FFM + {@code Module.isNativeAccessEnabled()} 零警告选择器覆盖。
 * 同时，为保证 Maven Surefire 等非打包目录（{@code target/classes}）在 JDK 22/24/25+ 下运行单测时
 * 也不会触发 {@code WARNING: A restricted method in java.lang.System has been called}，本基线类在检测到
 * JVM 主版本 &gt;= 22 且未开启原生访问授权时，同样自动路由至零警告 {@link SM9PureBackend}。
 */
final class SM9RuntimeSelector {

    static final String BACKEND_PROPERTY = "gmkit.sm9.backend";
    static final String REQUIRE_NATIVE_PROPERTY = "gmkit.sm9.requireNative";

    private SM9RuntimeSelector() {
    }

    static String activeTier() {
        return "JDK8-BASE";
    }

    static SM9Backend select(Throwable platformError) {
        String policy = readProperty(BACKEND_PROPERTY, "auto").toLowerCase(Locale.ROOT);
        boolean requireNative = Boolean.parseBoolean(readProperty(REQUIRE_NATIVE_PROPERTY, "false"));

        if ("pure".equals(policy)) {
            if (requireNative) {
                return unavailableBackend(
                    new SM9Exception("已启用 gmkit.sm9.requireNative=true，禁止强制使用 pure 后端 / "
                        + "pure backend cannot satisfy gmkit.sm9.requireNative=true"),
                    platformError);
            }
            return new SM9PureBackend();
        }

        if ("auto".equals(policy) && !requireNative && platformError == null && jvmFeatureVersion() >= 22) {
            if (!isNativeAccessEnabledReflective()) {
                return new SM9PureBackend();
            }
        }

        return new SM9JniBackend(platformError);
    }

    private static String readProperty(String key, String fallback) {
        try {
            String value = System.getProperty(key);
            return (value != null && !value.trim().isEmpty()) ? value.trim() : fallback;
        } catch (SecurityException ignored) {
            return fallback;
        }
    }

    private static int jvmFeatureVersion() {
        try {
            String spec = System.getProperty("java.specification.version", "1.8");
            if (spec.startsWith("1.")) {
                spec = spec.substring(2);
            }
            int dot = spec.indexOf('.');
            if (dot > 0) {
                spec = spec.substring(0, dot);
            }
            return Integer.parseInt(spec);
        } catch (RuntimeException ignored) {
            return 8;
        }
    }

    private static boolean isNativeAccessEnabledReflective() {
        try {
            Method getModule = Class.class.getMethod("getModule");
            Object module = getModule.invoke(SM9.class);
            Method isEnabled = module.getClass().getMethod("isNativeAccessEnabled");
            Object res = isEnabled.invoke(module);
            return Boolean.TRUE.equals(res);
        } catch (Exception ignored) {
            return false;
        }
    }

    static SM9Backend unavailableBackend(final Throwable rootError, Throwable platformError) {
        if (platformError != null && rootError != null && platformError != rootError) {
            rootError.addSuppressed(platformError);
        }
        return new UnavailableBackend(rootError);
    }

    static final class UnavailableBackend implements SM9Backend {
        private final Throwable rootError;

        UnavailableBackend(Throwable rootError) {
            this.rootError = rootError;
        }

        @Override public String version() { return SM9JniBackend.VERSION; }
        @Override public boolean isAvailable() { return false; }
        @Override public boolean isNative() { return false; }
        @Override public Throwable loadError() { return rootError; }
        @Override public long signMasterKeyGenerate() { return 0L; }
        @Override public void signMasterKeyFree(long masterKey) {}
        @Override public int signMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long signMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public int signMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) { return 0; }
        @Override public long signMasterPublicKeyFromPem(byte[] fileUtf8) { return 0L; }
        @Override public long signMasterKeyExtractKey(long masterKey, byte[] idUtf8) { return 0L; }
        @Override public void signKeyFree(long signKey) {}
        @Override public int signKeyInfoEncryptToPem(long signKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long signKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public long signCtxNew() { return 0L; }
        @Override public void signCtxFree(long ctx) {}
        @Override public int signInit(long ctx) { return 0; }
        @Override public int signUpdate(long ctx, byte[] data, int offset, int length) { return 0; }
        @Override public byte[] signFinish(long ctx, long signKey) { return null; }
        @Override public int verifyInit(long ctx) { return 0; }
        @Override public int verifyUpdate(long ctx, byte[] data, int offset, int length) { return 0; }
        @Override public int verifyFinish(long ctx, byte[] signature, long masterPublicKey, byte[] idUtf8) { return 0; }
        @Override public long encMasterKeyGenerate() { return 0L; }
        @Override public void encMasterKeyFree(long masterKey) {}
        @Override public int encMasterKeyInfoEncryptToPem(long masterKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long encMasterKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public int encMasterPublicKeyToPem(long masterKey, byte[] fileUtf8) { return 0; }
        @Override public long encMasterPublicKeyFromPem(byte[] fileUtf8) { return 0L; }
        @Override public long encMasterKeyExtractKey(long masterKey, byte[] idUtf8) { return 0L; }
        @Override public void encKeyFree(long encKey) {}
        @Override public int encKeyInfoEncryptToPem(long encKey, byte[] passUtf8, byte[] fileUtf8) { return 0; }
        @Override public long encKeyInfoDecryptFromPem(byte[] passUtf8, byte[] fileUtf8) { return 0L; }
        @Override public byte[] encrypt(long masterPublicKey, byte[] idUtf8, byte[] plaintext) { return null; }
        @Override public byte[] decrypt(long encKey, byte[] idUtf8, byte[] ciphertext) { return null; }
    }
}
