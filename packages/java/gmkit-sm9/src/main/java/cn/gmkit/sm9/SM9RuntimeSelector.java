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
                return SM9Dispatcher.unavailableBackend(
                    SM9PureBackend.VERSION,
                    new SM9Exception("已启用 gmkit.sm9.requireNative=true，禁止强制使用 pure 后端 / "
                        + "pure backend cannot satisfy gmkit.sm9.requireNative=true"),
                    platformError);
            }
            return SM9Dispatcher.javaBackend();
        }

        if (!"auto".equals(policy) && !"jni".equals(policy) && !"native".equals(policy) && !"ffm".equals(policy)) {
            return SM9Dispatcher.unavailableBackend(
                SM9JniBackend.VERSION,
                new SM9Exception("不支持的 gmkit.sm9.backend 配置: " + policy
                    + "（可选值：auto, pure, jni, ffm, native） / unsupported gmkit.sm9.backend: " + policy),
                platformError);
        }

        if ("ffm".equals(policy)) {
            return SM9Dispatcher.unavailableBackend(
                SM9Backend.nativeVersion("FFM", 0),
                new SM9Exception("FFM 后端需要以打包后的 Multi-Release JAR 运行于 JDK 22+ / "
                    + "FFM backend requires packaged Multi-Release JAR on JDK 22+"),
                platformError);
        }

        if (platformError != null) {
            return new SM9JniBackend(platformError);
        }

        if ("auto".equals(policy) && !requireNative) {
            try {
                if (!SM9NativeLoader.hasExplicitNativePath() && (!SM9NativeLoader.hasBundledRuntime()
                        || (jvmFeatureVersion() >= 22 && !isNativeAccessEnabledReflective()))) {
                    return SM9Dispatcher.javaBackend();
                }
            } catch (SecurityException | SM9Exception ex) {
                return SM9Dispatcher.unavailableBackend(SM9JniBackend.VERSION, ex, null);
            }
        }

        SM9JniBackend jni = new SM9JniBackend(null);
        if (jni.isAvailable() || requireNative || !"auto".equals(policy)) {
            return jni;
        }
        // 在 auto 模式下，仅当平台/架构无内置原生库（SM9UnsupportedPlatformException）、无任何 SecurityException
        // 且未显式指定 native.path 时，才回退至 Pure-Java；SHA-256 篡改校验失败或安全策略拒绝必须 fail-closed。
        if (isPureFallbackEligible(jni.loadError())) {
            return SM9Dispatcher.javaBackend();
        }
        return jni;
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
        try {
            return !SM9NativeLoader.hasExplicitNativePath();
        } catch (SecurityException ex) {
            return false;
        }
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
}
