package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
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

                // 0 字节空消息签名/验签一致性检查
                assertEquals(1, pure.signInit(ctx));
                assertEquals(1, pure.signUpdate(ctx, new byte[0], 0, 0));
                byte[] emptySig = pure.signFinish(ctx, signKey);
                assertEquals(1, pure.verifyInit(ctx));
                assertEquals(1, pure.verifyUpdate(ctx, new byte[0], 0, 0));
                assertEquals(1, pure.verifyFinish(ctx, emptySig, loadedMpk, id));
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
    void pureJavaShouldRejectOutOfSubgroupG2PointAndHandleDegeneratePublicKeysGracefully() {
        // 旧实现生成的扭曲线点 x = (1, 1)，不属于 G2。两种编码都必须拒绝。
        assertNull(G2Point.fromOctets(Hex.decode(
            "0400000000000000000000000000000000000000000000000000000000000000"
            + "0100000000000000000000000000000000000000000000000000000000000000"
            + "019324098b67dd1ccfb2bc8054215aaf13516d207bd61c4b8b3876c76edf7aa9"
            + "ec9782d17c0113ff75963b71b2afb4eb089a6c6ac94e599b48be78baaf3a5d5f"
            + "96")));
        assertNull(G2Point.fromOctets(Hex.decode(
            "0200000000000000000000000000000000000000000000000000000000000000"
            + "0100000000000000000000000000000000000000000000000000000000000000"
            + "01")));
        assertTrue(SM9PureMath.P2.addFull(SM9PureMath.P2.mul(SM9PureMath.N.subtract(BigInteger.ONE))).isInfinity());

        // 退化主公钥：Ppub-s = [-H1(ID||0x01)]P2 与 Ppub-e = [-H1(ID||0x03)]P1 不得抛出未捕获 ArithmeticException
        SM9PureBackend pure = new SM9PureBackend();
        byte[] id = "degenerate-key@gmkit.cn".getBytes(StandardCharsets.UTF_8);
        byte[] msg = "degenerate-test".getBytes(StandardCharsets.UTF_8);

        long validSignMsk = pure.signMasterKeyGenerate();
        long validSignKey = pure.signMasterKeyExtractKey(validSignMsk, id);
        long ctx = pure.signCtxNew();
        try {
            assertEquals(1, pure.signInit(ctx));
            assertEquals(1, pure.signUpdate(ctx, msg, 0, msg.length));
            byte[] validSig = pure.signFinish(ctx, validSignKey);

            // H1(id || 0x01) 对应的逆元标量 k = N - H1(id || 0x01) 使得 [H1]P2 + [k]P2 == O
            BigInteger h1Sign = invokeHash1(id, (byte) 0x01);
            G2Point degenPpubs = SM9PureMath.P2.mul(SM9PureMath.N.subtract(h1Sign));
            Path degenSignPem = tempDir.resolve("degen_sign_mpk.pem");
            assertEquals(1, SM9PurePrimitives.writePemFile(
                degenSignPem.toString().getBytes(StandardCharsets.UTF_8),
                SM9PurePrimitives.PEM_SIGN_MASTER_PUBLIC_KEY,
                SM9PurePrimitives.derSeq(SM9PurePrimitives.derBitOctets(degenPpubs.toUncompressedOctets())),
                false));
            long degenSignHandle = pure.signMasterPublicKeyFromPem(
                degenSignPem.toString().getBytes(StandardCharsets.UTF_8));
            assertTrue(degenSignHandle != 0L);
            try {
                assertEquals(1, pure.verifyInit(ctx));
                assertEquals(1, pure.verifyUpdate(ctx, msg, 0, msg.length));
                assertEquals(0, pure.verifyFinish(ctx, validSig, degenSignHandle, id));
            } finally {
                pure.signMasterKeyFree(degenSignHandle);
            }

            BigInteger h1Enc = invokeHash1(id, (byte) 0x03);
            G1Point degenPpube = SM9PureMath.P1.mul(SM9PureMath.N.subtract(h1Enc));
            Path degenEncPem = tempDir.resolve("degen_enc_mpk.pem");
            assertEquals(1, SM9PurePrimitives.writePemFile(
                degenEncPem.toString().getBytes(StandardCharsets.UTF_8),
                SM9PurePrimitives.PEM_ENC_MASTER_PUBLIC_KEY,
                SM9PurePrimitives.derSeq(SM9PurePrimitives.derBitOctets(degenPpube.toUncompressedOctets())),
                false));
            long degenEncHandle = pure.encMasterPublicKeyFromPem(
                degenEncPem.toString().getBytes(StandardCharsets.UTF_8));
            assertTrue(degenEncHandle != 0L);
            try {
                assertNull(pure.encrypt(degenEncHandle, id, msg));
            } finally {
                pure.encMasterKeyFree(degenEncHandle);
            }
        } finally {
            pure.signCtxFree(ctx);
            pure.signKeyFree(validSignKey);
            pure.signMasterKeyFree(validSignMsk);
        }
    }

    private static BigInteger invokeHash1(byte[] id, byte hid) {
        try {
            java.lang.reflect.Method m = SM9PureBackend.class.getDeclaredMethod("hash1", byte[].class, byte.class);
            m.setAccessible(true);
            return (BigInteger) m.invoke(null, id, Byte.valueOf(hid));
        } catch (Exception ex) {
            throw new IllegalStateException(ex);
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
            if (!available) {
                throw new IllegalStateException(SM9.nativeLoadErrorMessage());
            }
            byte[] msg = "zero-warning-probe".getBytes(StandardCharsets.UTF_8);
            try (SM9SignMasterKey msk = SM9.generateSignMasterKey();
                 SM9SignKey sk = msk.extractKey("probe@gmkit.cn")) {
                byte[] sig = SM9.sign(sk, msg);
                if (!SM9.verify(msk, "probe@gmkit.cn", msg, sig)) {
                    throw new IllegalStateException("Probe signature verification failed");
                }
            }
            System.out.println("ZERO_WARNING_PROBE_OK available=" + available + " version=" + SM9.nativeVersion());
        }
    }
}
