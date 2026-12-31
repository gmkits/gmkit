package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 验证纯 Java SM9 引擎往返及隔离 JVM 在无 {@code --enable-native-access} 参数启动时标准错误流 0 警告。
 */
class SM9ZeroWarningProcessTest {

    @TempDir
    Path tempDir;

    @Test
    void pureJavaEngineShouldRoundTripSignVerifyEncryptDecryptAndPem() {
        SM9PureBackend pure = new SM9PureBackend();
        assertTrue(pure.isAvailable());
        assertFalse(pure.isNative());

        byte[] id = "zero-warn@gmkit.cn".getBytes(StandardCharsets.UTF_8);
        byte[] msg = "gmkit-sm9-pure-java-roundtrip".getBytes(StandardCharsets.UTF_8);
        byte[] pass = "Passw0rd-纯Java!".getBytes(StandardCharsets.UTF_8);
        byte[] signMskPem = tempDir.resolve("sign_msk.pem").toString().getBytes(StandardCharsets.UTF_8);
        byte[] signMpkPem = tempDir.resolve("sign_mpk.pem").toString().getBytes(StandardCharsets.UTF_8);

        long signMsk = pure.signMasterKeyGenerate();
        long signKey = pure.signMasterKeyExtractKey(signMsk, id);
        long ctx = pure.signCtxNew();
        try {
            assertEquals(1, pure.signMasterKeyInfoEncryptToPem(signMsk, pass, signMskPem));
            assertEquals(1, pure.signMasterPublicKeyToPem(signMsk, signMpkPem));
            assertEquals(1, pure.signInit(ctx));
            assertEquals(1, pure.signUpdate(ctx, msg, 0, msg.length));
            byte[] sig = pure.signFinish(ctx, signKey);

            long loadedMpk = pure.signMasterPublicKeyFromPem(signMpkPem);
            try {
                assertEquals(1, pure.verifyInit(ctx));
                assertEquals(1, pure.verifyUpdate(ctx, msg, 0, msg.length));
                assertEquals(1, pure.verifyFinish(ctx, sig, loadedMpk, id));
            } finally {
                pure.signMasterKeyFree(loadedMpk);
            }
        } finally {
            pure.signCtxFree(ctx);
            pure.signKeyFree(signKey);
            pure.signMasterKeyFree(signMsk);
        }

        long encMsk = pure.encMasterKeyGenerate();
        long encKey = pure.encMasterKeyExtractKey(encMsk, id);
        try {
            byte[] ct = pure.encrypt(encMsk, id, msg);
            assertArrayEquals(msg, pure.decrypt(encKey, id, ct));
        } finally {
            pure.encKeyFree(encKey);
            pure.encMasterKeyFree(encMsk);
        }
    }

    @Test
    void childJvmWithoutEnableNativeAccessShouldEmitZeroWarnings() throws Exception {
        String javaBin = Paths.get(System.getProperty("java.home"), "bin", "java").toString();
        String cp = System.getProperty("java.class.path");
        Path outLog = tempDir.resolve("stdout.log");
        Path errLog = tempDir.resolve("stderr.log");

        ProcessBuilder pb = new ProcessBuilder(
            javaBin,
            "-cp", cp,
            ZeroWarningProbe.class.getName(),
            tempDir.toString()
        );
        for (String envKey : Arrays.asList("JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS")) {
            pb.environment().remove(envKey);
        }
        Process child = pb.redirectOutput(outLog.toFile()).redirectError(errLog.toFile()).start();
        try {
            assertTrue(child.waitFor(20, TimeUnit.SECONDS), "child JVM timed out");
            String stdout = new String(Files.readAllBytes(outLog), StandardCharsets.UTF_8);
            String stderr = new String(Files.readAllBytes(errLog), StandardCharsets.UTF_8);
            assertEquals(0, child.exitValue(), "stdout=" + stdout + "\nstderr=" + stderr);
            assertFalse(stderr.contains("WARNING:"), "Unexpected JVM restricted warning on stderr:\n" + stderr);
            assertTrue(stdout.contains("ZERO_WARNING_PROBE_OK"), stdout);
        } finally {
            child.destroyForcibly();
        }
    }

    public static final class ZeroWarningProbe {
        public static void main(String[] args) {
            boolean available = SM9.isAvailable();
            if (available) {
                byte[] msg = "zero-warning-probe".getBytes(StandardCharsets.UTF_8);
                try (SM9SignMasterKey msk = SM9.generateSignMasterKey();
                     SM9SignKey sk = msk.extractKey("probe@gmkit.cn")) {
                    byte[] sig = SM9.sign(sk, msg);
                    if (!SM9.verify(msk, "probe@gmkit.cn", msg, sig)) {
                        throw new IllegalStateException("Probe signature verification failed");
                    }
                }
            }
            System.out.println("ZERO_WARNING_PROBE_OK available=" + available + " version=" + SM9.nativeVersion());
        }
    }
}
