package cn.gmkit.sm9;

import java.util.Locale;

/**
 * JDK 22+ Multi-Release SM9 后端选择器（JEP 454 Project Panama FFM + JEP 454/472 零受限方法警告分流）。
 * <p>
 * 路由规则：
 * <ol>
 *     <li>若显式设置 {@code -Dgmkit.sm9.backend=pure}：使用零警告 {@link SM9PureBackend}（除非同时要求 {@code requireNative=true}）；</li>
 *     <li>若显式设置 {@code -Dgmkit.sm9.backend=jni}：强制走 {@link SM9JniBackend}；</li>
 *     <li>若显式设置 {@code -Dgmkit.sm9.backend=ffm|native} 或 {@code -Dgmkit.sm9.requireNative=true}：走 {@link SM9FfmBackend}；</li>
 *     <li>默认 {@code auto} 模式：先通过 JDK 22 标准无警告 API {@code SM9.class.getModule().isNativeAccessEnabled()} 判断当前模块是否获授原生访问权限：
 *         <ul>
 *             <li>已授权（{@code true}，例如传了 {@code --enable-native-access=ALL-UNNAMED} / {@code cn.gmkit.sm9} 或可执行 JAR 清单声明 {@code Enable-Native-Access}）：优先加载 {@link SM9FfmBackend}（无原生库时无缝回退 {@link SM9PureBackend}），全程 0 控制台警告；</li>
 *             <li>未授权（{@code false}，用户直接裸跑 {@code java -cp ...}）：不调用任何受限的 {@code Linker} 或 {@code System.load}，直接启用 {@link SM9PureBackend}，实现 100% 零控制台警告与开箱即用。</li>
 *         </ul>
 *     </li>
 * </ol>
 */
final class SM9RuntimeSelector {

    static final String BACKEND_PROPERTY = "gmkit.sm9.backend";
    static final String REQUIRE_NATIVE_PROPERTY = "gmkit.sm9.requireNative";

    private SM9RuntimeSelector() {
    }

    static String activeTier() {
        return "JDK22-FFM";
    }

    static SM9Backend select(Throwable platformError) {
        if (platformError != null) {
            return unavailableBackend(platformError, null);
        }

        String policy = readProperty(BACKEND_PROPERTY, "auto").toLowerCase(Locale.ROOT);
        boolean requireNative = Boolean.parseBoolean(readProperty(REQUIRE_NATIVE_PROPERTY, "false"));

        if ("pure".equals(policy)) {
            if (requireNative) {
                return unavailableBackend(
                    new SM9Exception("已启用 gmkit.sm9.requireNative=true，禁止强制使用 pure 后端 / "
                        + "pure backend cannot satisfy gmkit.sm9.requireNative=true"),
                    null);
            }
            return new SM9PureBackend();
        }

        if ("jni".equals(policy)) {
            return new SM9JniBackend(null);
        }

        if ("ffm".equals(policy) || "native".equals(policy) || requireNative) {
            SM9FfmBackend ffm = new SM9FfmBackend(null);
            if (!ffm.isAvailable() && ffm.isMissingCAbiSymbols() && !"ffm".equals(policy)) {
                return new SM9JniBackend(null);
            }
            return ffm;
        }

        // 默认 auto 模式：利用 JDK 22 标准无警告模块权限查询实现 0 受限告警分流。
        if (!SM9.class.getModule().isNativeAccessEnabled()) {
            return new SM9PureBackend();
        }

        SM9FfmBackend ffm = new SM9FfmBackend(null);
        if (ffm.isAvailable()) {
            return ffm;
        }
        if (ffm.isMissingCAbiSymbols()) {
            SM9JniBackend jni = new SM9JniBackend(null);
            if (jni.isAvailable()) {
                return jni;
            }
        }
        return new SM9PureBackend();
    }

    private static String readProperty(String key, String fallback) {
        String value = System.getProperty(key);
        return (value != null && !value.trim().isEmpty()) ? value.trim() : fallback;
    }

    static SM9Backend unavailableBackend(Throwable rootError, Throwable platformError) {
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

        @Override public String version() { return SM9FfmBackend.VERSION; }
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
