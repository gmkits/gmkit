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
            return new SM9PureBackend();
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
        } catch (SecurityException ex) {
            return SM9Dispatcher.unavailableBackend(SM9FfmBackend.VERSION, ex, null);
        }
        if (!explicitPath && !SM9.class.getModule().isNativeAccessEnabled()) {
            return new SM9PureBackend();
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
            return new SM9PureBackend();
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
