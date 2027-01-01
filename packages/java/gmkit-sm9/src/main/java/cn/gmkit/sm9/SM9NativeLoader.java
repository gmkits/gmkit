package cn.gmkit.sm9;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * SM9 native 库加载器，负责按操作系统 / CPU 架构定位、校验（SHA-256）并加载 SM9 动态库。
 *
 * <h2>加载策略</h2>
 * <ul>
 *     <li>显式属性 {@code -Dgmkit.sm9.native.path=/abs/path/to/libgmkitsm9.so}：强制只加载指定文件（失败即报错，不静默回退）；</li>
 *     <li>FFM（JDK 22+）：优先解压并校验 JAR 内置 {@code META-INF/gmkit/sm9-native.sha256} 签章资源；仅当 JAR 未打包当前平台资源时，
 *         才扫描 {@code java.library.path} 中的非当前工作目录（排除 {@code .} 及相对路径）绝对目录；</li>
 *     <li>JNI（JDK 8~21）：优先校验内置资源，未打包当前平台时再尝试 {@code System.loadLibrary("gmkitsm9")}。</li>
 * </ul>
 *
 * <h2>平台标识</h2>
 * {@code linux-x86_64}、{@code linux-aarch64}、{@code darwin-x86_64}、{@code darwin-aarch64}、
 * {@code windows-x86_64}。
 *
 * <h2>依赖链</h2>
 * 内置 v2 只包含 gmkitsm9。外部 v1 桥接库依赖 GmSSL 的 {@code gmssl} 动态库，因此必须先加载 {@code gmssl}：
 * <ul>
 *     <li>Linux：{@code libgmssl.so.3} -> {@code libgmkitsm9.so}</li>
 *     <li>macOS：{@code libgmssl.3.dylib} -> {@code libgmkitsm9.dylib}</li>
 *     <li>Windows：{@code gmssl.dll} -> {@code gmkitsm9.dll}</li>
 * </ul>
 */
final class SM9NativeLoader {

    /**
     * 指定桥接库绝对路径的系统属性名。
     */
    static final String NATIVE_PATH_PROPERTY = "gmkit.sm9.native.path";

    /**
     * 桥接库基础名（不含平台前后缀）。
     */
    static final String BRIDGE_LIB_NAME = "gmkitsm9";

    private static final String RESOURCE_ROOT = "native";

    private static final String BUNDLE_METADATA = "META-INF/gmkit/sm9-native.properties";
    private static final String HASH_MANIFEST = "META-INF/gmkit/sm9-native.sha256";

    private static boolean loaded;
    private static boolean loadedBundle;

    static synchronized boolean loadedBundle() { return loadedBundle; }

    private static Set<String> declaredPlatforms() {
        try (InputStream in = openResource(BUNDLE_METADATA)) {
            if (in == null) return null;
            Properties props = new Properties();
            props.load(in);
            if (!"2".equals(props.getProperty("bundle.format"))
                    || !"2".equals(props.getProperty("abi.version"))
                    || !"gmkit-sm9-rs".equals(props.getProperty("engine"))) {
                throw new SM9Exception("Unsupported SM9 bundle or ABI");
            }
            Set<String> platforms = new HashSet<>();
            for (String item : props.getProperty("platforms", "").split(",", -1)) {
                String platform = item.trim();
                if (!platform.matches("[a-z0-9_]+-[a-z0-9_]+") || !platforms.add(platform)) {
                    throw new SM9Exception("Invalid SM9 bundle platforms");
                }
            }
            return platforms;
        } catch (IllegalArgumentException | IOException ex) {
            throw new SM9Exception("Invalid SM9 bundle", ex);
        }
    }

    private static Path[] extractedBundledFfmPaths;

    private SM9NativeLoader() {
    }

    /**
     * 判断调用方是否显式设置了 {@code -Dgmkit.sm9.native.path}。
     *
     * @return 已显式设置非空白路径时返回 {@code true}
     */
    static boolean hasExplicitNativePath() {
        String explicit = System.getProperty(NATIVE_PATH_PROPERTY);
        return explicit != null && !explicit.trim().isEmpty();
    }

    /**
     * 解析显式指定的 {@code -Dgmkit.sm9.native.path} 供 FFM 使用（不调用受限方法）。
     *
     * @return 未设置属性时返回 {@code null}；已设置时返回 {@code [dependencyPathOrNull, bridgePath]}
     * @throws SM9Exception 显式路径非法或目标文件不存在时抛出
     */
    static Path[] resolveExplicitPathsForFfm() {
        String explicit = System.getProperty(NATIVE_PATH_PROPERTY);
        if (explicit == null || explicit.trim().isEmpty()) {
            return null;
        }
        final Path bridge;
        try {
            bridge = Paths.get(explicit.trim()).toAbsolutePath().normalize();
        } catch (RuntimeException ex) {
            throw new SM9Exception(SM9Messages.nativeUnavailable(ex), ex);
        }
        if (!Files.isRegularFile(bridge)) {
            throw new SM9Exception(SM9Messages.nativeUnavailable(
                new IllegalStateException("指定的 native 库不存在 / explicit native library not found: " + bridge)));
        }
        Path dir = bridge.getParent();
        Path dep = (dir != null && Files.isRegularFile(dir.resolve(dependencyLibFileName())))
            ? dir.resolve(dependencyLibFileName())
            : null;
        return new Path[]{dep, bridge};
    }

    /**
     * 解压并严格校验（SHA-256）JAR 内置动态库供 JDK 22+ FFM 使用。
     *
     * @return 长度为 2 的路径数组 {@code [dependencyPath, bridgePath]}
     * @throws SM9UnsupportedPlatformException 当前平台不支持或 JAR 未打包 native 资源时抛出
     * @throws SM9Exception                    SHA-256 清单缺失/损坏或动态库摘要不匹配时抛出（必须 fail-closed）
     */
    static synchronized Path[] extractBundledPathsForFfm() {
        if (extractedBundledFfmPaths != null) {
            return extractedBundledFfmPaths;
        }
        extractedBundledFfmPaths = extractVerifiedBundledPair("gmkit-sm9-ffm-");
        return extractedBundledFfmPaths;
    }

    /**
     * 在 {@code java.library.path} 中扫描非当前工作目录的绝对目录候选库（供未打包本地开发/测试环境使用，拒绝 {@code .} 防当前目录劫持）。
     *
     * @return 找到时返回 {@code [dependencyPathOrNull, bridgePath]}，否则返回 {@code null}
     */
    static Path[] findSystemLibraryPathsForFfm() {
        String libPathProp = System.getProperty("java.library.path", "");
        if (libPathProp.isEmpty()) {
            return null;
        }
        Path cwd = null;
        try {
            String userDir = System.getProperty("user.dir");
            if (userDir != null && !userDir.trim().isEmpty()) {
                cwd = Paths.get(userDir.trim()).toAbsolutePath().normalize();
            }
        } catch (RuntimeException ignored) {
            // 忽略受限 user.dir，后续仍强制要求绝对路径且排除 "."
        }

        String bridgeName = bridgeLibFileName();
        String depName = dependencyLibFileName();
        for (String entry : libPathProp.split(Pattern.quote(File.pathSeparator))) {
            if (entry == null) {
                continue;
            }
            String trimmed = entry.trim();
            if (trimmed.isEmpty() || ".".equals(trimmed)) {
                continue;
            }
            try {
                Path raw = Paths.get(trimmed);
                if (!raw.isAbsolute()) {
                    continue;
                }
                Path dir = raw.normalize();
                if (cwd != null && dir.equals(cwd)) {
                    continue;
                }
                Path bridgeCandidate = dir.resolve(bridgeName);
                if (Files.isRegularFile(bridgeCandidate)) {
                    Path depCandidate = dir.resolve(depName);
                    return new Path[]{
                        Files.isRegularFile(depCandidate) ? depCandidate : null,
                        bridgeCandidate
                    };
                }
            } catch (InvalidPathException ignored) {
                // 忽略非法路径片段
            }
        }
        return null;
    }

    /**
     * 加载 SM9 native 库；该方法幂等，重复调用只会加载一次。
     *
     * @throws SM9UnsupportedPlatformException 当前平台不支持或无可用 native 库
     * @throws SM9Exception                    加载过程中发生 IO 或链接错误
     */
    static synchronized void load() {
        if (loaded) {
            return;
        }

        // 1. 显式指定的绝对路径。
        String explicit = System.getProperty(NATIVE_PATH_PROPERTY);
        if (explicit != null && !explicit.trim().isEmpty()) {
            loadFromExplicitPath(explicit.trim());
            loaded = true;
            return;
        }

        // Only an absent target permits a system lookup. Never bypass a broken bundle.
        SM9UnsupportedPlatformException unbundled = null;
        if (hasBundledRuntime()) {
            try {
                loadFromResources();
                loaded = true;
                return;
            } catch (SM9UnsupportedPlatformException ex) {
                unbundled = ex;
            }
        }

        // 2. 系统已安装（java.library.path）。
        Throwable systemLoadError;
        try {
            System.loadLibrary(BRIDGE_LIB_NAME);
            loaded = true;
            return;
        } catch (UnsatisfiedLinkError | RuntimeException ex) {
            if (unbundled != null) {
                unbundled.addSuppressed(ex);
                throw unbundled;
            }
            systemLoadError = ex;
        }

        // 3. JAR 内置资源。
        try {
            loadFromResources();
        } catch (SM9Exception | SecurityException ex) {
            ex.addSuppressed(systemLoadError);
            throw ex;
        }
        loaded = true;
    }

    private static void loadFromExplicitPath(String path) {
        final Path bridge;
        try {
            bridge = java.nio.file.Paths.get(path);
        } catch (RuntimeException ex) {
            throw new SM9Exception(SM9Messages.nativeUnavailable(ex), ex);
        }
        SM9Exports.check(bridge, false);
        Path dir = bridge.toAbsolutePath().getParent();
        Throwable dependencyError = null;
        if (dir != null) {
            // 显式路径允许依赖已经由系统提供；若同目录文件存在则优先尝试加载。
            dependencyError = tryLoadFromFile(dir.resolve(dependencyLibFileName()));
        }
        try {
            System.load(bridge.toAbsolutePath().toString());
        } catch (UnsatisfiedLinkError | RuntimeException ex) {
            SM9Exception failure = new SM9Exception(SM9Messages.nativeUnavailable(ex), ex);
            addSuppressed(failure, dependencyError);
            throw failure;
        }
    }

    private static void loadFromResources() {
        Path[] pair = extractVerifiedBundledPair("gmkit-sm9-");
        Path dependencyFile = pair[0];
        Path bridgeFile = pair[1];
        boolean success = false;
        try {
            SM9Exports.check(bridgeFile, true);
            Throwable dependencyError = tryLoadFromFile(dependencyFile);
            if (dependencyError != null) {
                throw new SM9Exception(SM9Messages.nativeUnavailable(dependencyError), dependencyError);
            }
            try {
                System.load(bridgeFile.toAbsolutePath().toString());
            } catch (UnsatisfiedLinkError | RuntimeException ex) {
                throw new SM9Exception(SM9Messages.nativeUnavailable(ex), ex);
            }
            loadedBundle = true;
            success = true;
        } finally {
            if (!success) {
                Path tempDir = bridgeFile.getParent();
                deleteQuietly(bridgeFile);
                deleteQuietly(dependencyFile);
                deleteQuietly(tempDir);
            }
        }
    }

    private static Path[] extractVerifiedBundledPair(String tempPrefix) {
        Set<String> platforms = declaredPlatforms();
        Map<String, String> hashes = platforms == null ? null : loadHashManifest();
        if (platforms == null && hasResource(HASH_MANIFEST)) {
            throw new SM9Exception("Missing SM9 bundle metadata");
        }
        String platform = detectPlatform();
        String bridge = bridgeLibFileName();
        String bridgeResource = RESOURCE_ROOT + "/" + platform + "/" + bridge;

        if (platforms != null && !platforms.contains(platform)) {
            String prefix = RESOURCE_ROOT + "/" + platform + "/";
            if (hasResource(bridgeResource) || hashes.keySet().stream().anyMatch(name -> name.startsWith(prefix))) {
                throw new SM9Exception("Undeclared SM9 bundle resource for " + platform);
            }
            throw new SM9UnsupportedPlatformException("No bundled SM9 library for " + platform);
        }

        Path tempDir = createRestrictedTempDirectory(tempPrefix);
        Path bridgeFile = null;
        boolean success = false;
        try {
            // 区分“未打包 native 的本地开发类目录”与“已携带 native 但缺失 SHA-256 清单的篡改包”。
            if (platforms == null && !hasResource(HASH_MANIFEST) && !hasResource(bridgeResource)) {
                throw new SM9UnsupportedPlatformException(
                    SM9Messages.nativeUnavailable(new IllegalStateException(
                        "JAR 未内置当前平台 native 资源 / bundled native resources not present for " + platform)));
            }

            if (platforms == null) throw new SM9Exception("Missing SM9 bundle metadata");
            bridgeFile = extractIfPresent(platform, bridge, tempDir, hashes);
            if (bridgeFile == null) throw new SM9Exception("Missing SM9 resource: " + bridgeResource);
            restrictExtractedLibraryPermissions(bridgeFile);
            success = true;
            return new Path[]{null, bridgeFile.toAbsolutePath()};
        } finally {
            if (!success) {
                deleteQuietly(bridgeFile);
                deleteQuietly(tempDir);
            }
        }
    }

    private static Path createRestrictedTempDirectory(String prefix) {
        final Path tempDir;
        try {
            Set<PosixFilePermission> dirPerms = EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE);
            Path created;
            try {
                created = Files.createTempDirectory(prefix, PosixFilePermissions.asFileAttribute(dirPerms));
            } catch (UnsupportedOperationException ignored) {
                created = Files.createTempDirectory(prefix);
            }
            tempDir = created;
        } catch (IOException e) {
            throw new SM9Exception(SM9Messages.nativeUnavailable(e), e);
        }
        tempDir.toFile().deleteOnExit();
        return tempDir;
    }

    private static void restrictExtractedLibraryPermissions(Path file) {
        try {
            Set<PosixFilePermission> perms = EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE);
            Files.setPosixFilePermissions(file, perms);
        } catch (UnsupportedOperationException | IOException ignored) {
            // 非 POSIX 文件系统（如 Windows）忽略 POSIX 权限位
        }
    }

    // 只有其中一个清单也视为原生包，交由加载器检验，不能静默绕过损坏的包。
    static boolean hasBundledRuntime() {
        return hasResource(BUNDLE_METADATA) || hasResource(HASH_MANIFEST);
    }

    private static boolean hasResource(String resource) {
        try (InputStream in = openResource(resource)) {
            return in != null;
        } catch (IOException ex) {
            throw new SM9Exception("Cannot check SM9 resource: " + resource, ex);
        }
    }

    private static InputStream openResource(String resource) {
        ClassLoader loader = SM9NativeLoader.class.getClassLoader();
        return loader != null
                ? loader.getResourceAsStream(resource)
                : ClassLoader.getSystemResourceAsStream(resource);
    }

    private static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
            // Windows 上已加载 DLL 可能仍被进程占用，回退给 deleteOnExit 处理。
        }
    }

    private static Path extractIfPresent(
            String platform, String fileName, Path targetDir, Map<String, String> hashes) {
        String resource = RESOURCE_ROOT + "/" + platform + "/" + fileName;
        try (InputStream in = openResource(resource)) {
            if (in == null) {
                return null;
            }
            if (hashes == null) {
                throw new SM9Exception("SM9 native 未提供 SHA-256 清单 / native hash manifest is unavailable");
            }
            String expected = hashes.get(resource);
            if (expected == null) {
                throw new SM9Exception("SM9 native 未登记 SHA-256: " + resource
                        + " / native resource is not listed in the hash manifest");
            }
            Path target = targetDir.resolve(fileName);
            target.toFile().deleteOnExit();
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (OutputStream out = Files.newOutputStream(target)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = in.read(buffer)) != -1) {
                    digest.update(buffer, 0, read);
                    out.write(buffer, 0, read);
                }
                out.flush();
            }
            String actual = toHex(digest.digest());
            if (!expected.equals(actual)) {
                deleteQuietly(target);
                throw new SM9Exception("SM9 native SHA-256 校验失败: " + resource
                        + "，期望 " + expected + "，实际 " + actual);
            }
            return target;
        } catch (NoSuchAlgorithmException | IOException e) {
            throw new SM9Exception(SM9Messages.nativeUnavailable(e), e);
        }
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        // 使用固定缓冲区复制，兼容 JDK 8。
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
        out.flush();
    }

    private static Throwable tryLoadFromFile(Path file) {
        if (file == null || !Files.exists(file)) {
            return null;
        }
        try {
            System.load(file.toAbsolutePath().toString());
            return null;
        } catch (UnsatisfiedLinkError | RuntimeException ex) {
            // 返回原因给上层；不能静默丢失依赖加载失败的诊断信息。
            return ex;
        }
    }

    private static Map<String, String> loadHashManifest() {
        try (InputStream in = openResource(HASH_MANIFEST)) {
            if (in == null) {
                throw new SM9Exception("SM9 JAR 缺少 native SHA-256 清单 / native hash manifest is missing");
            }
            byte[] bytes = readAll(in);
            Map<String, String> result = new HashMap<>();
            String text = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
            for (String line : text.split("\\R")) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }
                String[] parts = trimmed.split("\\s+", 2);
                if (parts.length != 2 || !parts[0].matches("[0-9a-fA-F]{64}")) {
                    throw new SM9Exception("SM9 native SHA-256 清单格式无效 / invalid native hash manifest entry: " + line);
                }
                String resource = parts[1].trim();
                if (result.put(resource, parts[0].toLowerCase(Locale.ROOT)) != null) {
                    throw new SM9Exception("SM9 native SHA-256 清单条目重复 / duplicate native hash entry: " + resource);
                }
            }
            if (result.isEmpty()) throw new SM9Exception("Empty SM9 native hash manifest");
            return result;
        } catch (IOException ex) {
            throw new SM9Exception(SM9Messages.nativeUnavailable(ex), ex);
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        copy(in, out);
        return out.toByteArray();
    }

    private static String toHex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            result.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        }
        return result.toString();
    }

    private static void addSuppressed(Throwable target, Throwable cause) {
        if (cause != null && cause != target) {
            target.addSuppressed(cause);
        }
    }

    /**
     * 探测当前平台标识，例如 {@code linux-x86_64}。
     *
     * @return 平台标识
     * @throws SM9UnsupportedPlatformException 无法识别的操作系统或架构
     */
    static String detectPlatform() {
        String os = osToken();
        String arch = archToken();
        return os + "-" + arch;
    }

    private static String osToken() {
        String osName = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (osName.contains("linux")) {
            return "linux";
        }
        if (osName.contains("mac") || osName.contains("darwin")) {
            return "darwin";
        }
        if (osName.contains("windows")) {
            return "windows";
        }
        throw new SM9UnsupportedPlatformException(
                SM9Messages.nativeUnavailable(new IllegalStateException(
                        "不支持的操作系统 / unsupported OS: " + osName)));
    }

    private static String archToken() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        if (arch.equals("amd64") || arch.equals("x86_64") || arch.equals("x64")) {
            return "x86_64";
        }
        if (arch.equals("aarch64") || arch.equals("arm64")) {
            return "aarch64";
        }
        throw new SM9UnsupportedPlatformException(
                SM9Messages.nativeUnavailable(new IllegalStateException(
                        "不支持的 CPU 架构 / unsupported CPU arch: " + arch)));
    }

    private static String bridgeLibFileName() {
        String osName = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (osName.contains("windows")) {
            return BRIDGE_LIB_NAME + ".dll";
        }
        if (osName.contains("mac") || osName.contains("darwin")) {
            return "lib" + BRIDGE_LIB_NAME + ".dylib";
        }
        return "lib" + BRIDGE_LIB_NAME + ".so";
    }

    private static String dependencyLibFileName() {
        String osName = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (osName.contains("windows")) {
            return "gmssl.dll";
        }
        if (osName.contains("mac") || osName.contains("darwin")) {
            return "libgmssl.3.dylib";
        }
        return "libgmssl.so.3";
    }
}
