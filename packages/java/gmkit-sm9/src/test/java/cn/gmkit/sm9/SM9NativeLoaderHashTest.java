package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;
import org.junit.jupiter.api.io.TempDir;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 隔离 JVM 只读取测试 JAR，覆盖真正的资源查找、清单解析和加载前校验。 */
@EnabledIf(value = "cn.gmkit.sm9.SM9Assumptions#platformSupportedOrNativeRequired",
        disabledReason = "Resource fixture requires a supported platform; native-required builds never skip")
class SM9NativeLoaderHashTest {
    @TempDir
    Path directory;
    private static final byte[] CONTENT = "not-a-native-library".getBytes(StandardCharsets.UTF_8);

    @Test
    void rejectsMissingManifest() throws Exception {
        runFixture(null, false, "native hash manifest is missing");
    }

    @Test
    void rejectsMalformedManifest() throws Exception {
        runFixture("invalid entry\n", false, "invalid native hash manifest entry");
    }

    @Test
    void rejectsDuplicateManifestEntry() throws Exception {
        String entry = entry(dependencyResource());
        runFixture(entry + entry, false, "duplicate native hash entry");
    }

    @Test
    void rejectsUnlistedResource() throws Exception {
        runFixture(entry(dependencyResource()), false, "native resource is not listed");
    }

    @Test
    void rejectsTamperedBridgeBeforeLoading() throws Exception {
        runFixture(entry(dependencyResource()) + entry(bridgeResource()), true, bridgeResource());
    }

    @Test
    void matchingHashesReachExportValidation() throws Exception {
        runFixture(entry(dependencyResource()) + entry(bridgeResource()), false,
                "Invalid SM9 library exports");
    }

    private String dependencyResource() {
        String platform = SM9NativeLoader.detectPlatform();
        String file = platform.startsWith("windows") ? "gmssl.dll"
                : platform.startsWith("darwin") ? "libgmssl.3.dylib" : "libgmssl.so.3";
        return "native/" + platform + "/" + file;
    }

    private String bridgeResource() {
        String platform = SM9NativeLoader.detectPlatform();
        String file = platform.startsWith("windows") ? "gmkitsm9.dll"
                : platform.startsWith("darwin") ? "libgmkitsm9.dylib" : "libgmkitsm9.so";
        return "native/" + platform + "/" + file;
    }

    private String entry(String resource) throws Exception {
        StringBuilder hash = new StringBuilder();
        for (byte value : MessageDigest.getInstance("SHA-256").digest(CONTENT)) {
            hash.append(String.format(Locale.ROOT, "%02x", value & 0xff));
        }
        return hash + "  " + resource + "\n";
    }

    @Test
    void requiresValidTargetListAndConsistentArtifacts() throws Exception {
        String here = SM9NativeLoader.detectPlatform();
        String other = here.equals("linux-x86_64") ? "darwin-aarch64" : "linux-x86_64";
        String foreign = entry("native/" + other + "/libgmkitsm9.so");
        runFixture(entry(bridgeResource()), false, "Invalid SM9 bundle platforms", "", true);
        runFixture(entry(bridgeResource()), false, "Invalid SM9 bundle platforms", here + "," + here, true);
        runFixture(foreign, false, "Undeclared SM9 bundle resource", other, true);
        runFixture(entry(bridgeResource()), false, "Undeclared SM9 bundle resource", other, false);
        runFixture(entry(bridgeResource()), false, "Missing SM9 resource", here, false);
    }

    @Test
    void failsClosedOnDamagedBundleMetadataEvenOnUnsupportedArch() throws Exception {
        String here = SM9NativeLoader.detectPlatform();
        runFixture(null, false, "native hash manifest is missing", here, false, true, "-Dos.arch=riscv64");
        runFixture("invalid entry\n", false, "invalid native hash manifest entry", here, false, true,
                "-Dos.arch=riscv64");
        runFixture(entry(bridgeResource()), false, "Missing SM9 bundle metadata", null, false, false,
                "-Dos.arch=riscv64");
    }

    private void runFixture(String manifest, boolean tamper, String expected) throws Exception {
        runFixture(manifest, tamper, expected, SM9NativeLoader.detectPlatform(), true);
    }

    private void runFixture(String manifest, boolean tamper, String expected, String platforms,
                            boolean includeBridge) throws Exception {
        runFixture(manifest, tamper, expected, platforms, includeBridge, true);
    }

    private void runFixture(String manifest, boolean tamper, String expected, String platforms,
                            boolean includeBridge, boolean includeProperties,
                            String... extraJvmArgs) throws Exception {
        Path jar = directory.resolve("fixture.jar");
        try (JarOutputStream output = new JarOutputStream(Files.newOutputStream(jar))) {
            for (Class<?> type : new Class<?>[] {SM9NativeLoaderHashProbe.class, SM9NativeLoader.class, SM9Messages.class,
                    SM9Exports.class, SM9Exception.class, SM9UnsupportedPlatformException.class}) {
                String name = type.getName().replace('.', '/') + ".class";
                output.putNextEntry(new JarEntry(name));
                try (InputStream input = type.getClassLoader().getResourceAsStream(name)) {
                    byte[] buffer = new byte[8192];
                    int count;
                    while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
                }
                output.closeEntry();
            }
            if (includeProperties) {
                writeEntry(output, "META-INF/gmkit/sm9-native.properties",
                        ("bundle.format=2\nabi.version=2\nengine=gmkit-sm9-rs\nplatforms=" + platforms + "\n")
                                .getBytes(StandardCharsets.UTF_8));
            }
            if (includeBridge) writeEntry(output, bridgeResource(), tamper ? new byte[] {0x01} : CONTENT);
            if (manifest != null) {
                writeEntry(output, "META-INF/gmkit/sm9-native.sha256", manifest.getBytes(StandardCharsets.UTF_8));
            }
        }
        Path log = directory.resolve("child.log");
        String java = Paths.get(System.getProperty("java.home"), "bin", "java").toString();
        List<String> command = new ArrayList<String>();
        command.add(java);
        command.add("-Djava.library.path=" + directory);
        command.addAll(Arrays.asList(extraJvmArgs));
        command.add("-cp");
        command.add(jar.toString());
        command.add(SM9NativeLoaderHashProbe.class.getName());
        ProcessBuilder builder = new ProcessBuilder(command);
        // 隔离外部 Java 参数，防止本机 runtime 或 agent 使损坏资源用例意外成功。
        for (String key : new String[] {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}) {
            builder.environment().remove(key);
        }
        Process child = builder.redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertTrue(child.waitFor(20, TimeUnit.SECONDS), "loader child JVM timed out");
            String diagnostic = new String(Files.readAllBytes(log), StandardCharsets.UTF_8);
            assertEquals(0, child.exitValue(), diagnostic);
            assertTrue(diagnostic.contains(expected), diagnostic);
            assertTrue(diagnostic.contains("BUNDLE_ONLY"), diagnostic);
            if (tamper) assertTrue(diagnostic.contains("SHA-256"), diagnostic);
        } finally {
            child.destroyForcibly();
        }
    }

    private void writeEntry(JarOutputStream output, String name, byte[] bytes) throws Exception {
        output.putNextEntry(new JarEntry(name));
        output.write(bytes);
        output.closeEntry();
    }
}

final class SM9NativeLoaderHashProbe {
    public static void main(String[] args) {
        try {
            SM9NativeLoader.load();
            throw new AssertionError("Fixture must never load successfully");
        } catch (SM9Exception expected) {
            expected.printStackTrace(System.out);
            System.out.println("LOADER_CAUSE=" + (expected.getCause() == null
                    ? "none" : expected.getCause().getClass().getName()));
            if (expected.getSuppressed().length != 0) {
                throw new AssertionError("Bundled load unexpectedly probed system paths", expected);
            }
            System.out.println("BUNDLE_ONLY");
        }
    }
}
