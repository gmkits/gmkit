package cn.gmkit.sm9;

import java.util.Locale;

/**
 * JDK 22+ Multi-Release SM9 后端选择器（JEP 454 Project Panama FFM + JEP 454/472 零受限方法警告分流）。
 * <p>
 * 标准包默认使用 Java + BC。带原生库的定制包仅在模块已授权时自动尝试 FFM。
 * 显式后端、原生路径和 requireNative 延续严格加载语义。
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
        String policy = readProperty(BACKEND_PROPERTY, "auto").toLowerCase(Locale.ROOT);
        boolean requireNative = Boolean.parseBoolean(readProperty(REQUIRE_NATIVE_PROPERTY, "false"));

        if ("pure".equals(policy)) {
            if (requireNative) {
                return SM9Dispatcher.unavailableBackend(
                    SM9PureBackend.VERSION,
                    new SM9Exception("已启用 gmkit.sm9.requireNative=true，禁止强制使用 pure 后端 / "
                        + "pure backend cannot satisfy gmkit.sm9.requireNative=true"),
                    platformError);
            }
            return SM9Dispatcher.javaBackend();
        }

        if (!"auto".equals(policy) && !"jni".equals(policy) && !"ffm".equals(policy) && !"native".equals(policy)) {
            return SM9Dispatcher.unavailableBackend(
                SM9FfmBackend.VERSION,
                new SM9Exception("不支持的 gmkit.sm9.backend 配置: " + policy
                    + "（可选值：auto, pure, jni, ffm, native） / unsupported gmkit.sm9.backend: " + policy),
                platformError);
        }

        if (platformError != null) {
            return SM9Dispatcher.unavailableBackend(SM9FfmBackend.VERSION, platformError, null);
        }

        if ("jni".equals(policy)) {
            return new SM9JniBackend(null);
        }

        if ("ffm".equals(policy) || "native".equals(policy) || requireNative) {
            SM9FfmBackend ffm = new SM9FfmBackend(null);
            if (!ffm.isAvailable() && ffm.isMissingCAbiSymbols() && !"ffm".equals(policy)) {
                return new SM9JniBackend(ffm.loadError());
            }
            return ffm;
        }

        // 默认 auto 模式：若显式指定了 native.path，必须执行原生加载（失败时 fail-closed，不静默回退）。
        final boolean explicitPath;
        try {
            explicitPath = SM9NativeLoader.hasExplicitNativePath();
            if (!explicitPath && (!SM9NativeLoader.hasBundledRuntime()
                    || !SM9.class.getModule().isNativeAccessEnabled())) {
                return SM9Dispatcher.javaBackend();
            }
        } catch (SecurityException | SM9Exception ex) {
            return SM9Dispatcher.unavailableBackend(SM9FfmBackend.VERSION, ex, null);
        }

        SM9FfmBackend ffm = new SM9FfmBackend(null);
        if (ffm.isAvailable()) {
            return ffm;
        }
        if (ffm.isMissingCAbiSymbols()) {
            // JNI is the last attempted backend. Its failure is primary and
            // the FFM diagnostic is retained as a suppressed exception.
            return new SM9JniBackend(ffm.loadError());
        }
        // 仅在未显式指定 native.path、无任何 SecurityException 且确实属于平台无内置原生库时回退 Pure-Java；
        // SHA-256 篡改校验失败或显式路径错误必须保留失败状态（fail-closed）。
        if (!explicitPath && isPureFallbackEligible(ffm.loadError())) {
            return SM9Dispatcher.javaBackend();
        }
        return ffm;
    }

    private static boolean isPureFallbackEligible(Throwable error) {
        if (!(error instanceof SM9UnsupportedPlatformException)) {
            return false;
        }
        if (error.getCause() instanceof SecurityException) {
            return false;
        }
        for (Throwable sup : error.getSuppressed()) {
            if (sup instanceof SecurityException) {
                return false;
            }
        }
        return true;
    }

    private static String readProperty(String key, String fallback) {
        try {
            String value = System.getProperty(key);
            return (value != null && !value.trim().isEmpty()) ? value.trim() : fallback;
        } catch (SecurityException ignored) {
            return fallback;
        }
    }
}
