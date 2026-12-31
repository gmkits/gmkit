package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PureMath.Fp2;
import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;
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
        // 1. 构造位于扭曲线 E'(Fp2): y^2 = x^3 + 5u 上但不属于阶 N 子群 G2 的点（[N]Q != O）
        BigInteger exp = SM9PureMath.P.subtract(BigInteger.ONE).shiftRight(1); // Euler 判别指数
        G2Point outOfSubgroup = null;
        for (int candidate = 1; candidate < 200; candidate++) {
            Fp2 x = new Fp2(BigInteger.valueOf(candidate), BigInteger.ONE);
            Fp2 rhs = x.sqr().mul(x).add(Fp2.FIVE_U);
            // 在 Fp2 中寻找使 x = (c, 0), rhs = c^3 + 5u；更简单地直接在 Fp 上取 y0 = 0？5u 不在 Fp。
            // 直接取 y = (a, b)，令 x^3 = y^2 - 5u，再在 Fp2 求立方根？不如直接寻找满足 Fp2 平方根的点，
            // 或利用 y = (1, 1) -> y^2 - 5u = (1 - 2) + (2 - 5)u = -1 - 3u，不一定有立方根；
            // 更直接：在 E'(Fp2) 阶 #E' = N * (2p - N) 中，寻找满足 y in Fp*u 或 x = 0 -> y^2 = 5u（无解）？
            // 标准确定性方法：对 Fp2 元素 z 计算 z^((p^2 - 1)/2) == 1，并用 Tonelli-Shanks / p ≡ 5 (mod 8) 公式开方！
            if (rhs != null) {
                Fp2 y = trySqrtFp2(rhs, exp);
                if (y != null) {
                    G2Point pt = new G2Point(x, y, Fp2.ONE);
                    if (pt.isOnCurve() && !pt.mul(SM9PureMath.N).isInfinity()) {
                        outOfSubgroup = pt;
                        break;
                    }
                }
            }
        }
        assertTrue(outOfSubgroup != null, "Expected to find a valid twist-curve point outside G2");
        byte[] rawTwistPoint = outOfSubgroup.toUncompressedOctets();
        assertNull(G2Point.fromUncompressedOctets(rawTwistPoint),
            "G2Point.fromUncompressedOctets must reject twist points outside prime-order subgroup G2");

        // 2. G2Point.addFull 互逆点相加必须严格返回规范 INFINITY
        assertTrue(SM9PureMath.P2.addFull(SM9PureMath.P2.neg()).isInfinity());

        // 3. 退化主公钥：Ppub-s = [-H1(ID||0x01)]P2 与 Ppub-e = [-H1(ID||0x03)]P1 不得抛出未捕获 ArithmeticException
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

    /** 在 Fp2 = Fp[u]/(u^2 + 2)（其中 p ≡ 5 mod 8）上求平方根供测试构造扭曲线非 G2 子群点。 */
    private static Fp2 trySqrtFp2(Fp2 val, BigInteger halfMinusOne) {
        // 设 y = y0 + y1*u，则 y0^2 - 2*y1^2 = a0 且 2*y0*y1 = a1 => norm = a0^2 + 2*a1^2 = (y0^2 + 2*y1^2)^2
        BigInteger a0 = val.a0;
        BigInteger a1 = val.a1;
        BigInteger norm = SM9PureMath.fpAdd(SM9PureMath.fpSqr(a0), SM9PureMath.fpDbl(SM9PureMath.fpSqr(a1)));
        BigInteger s = sqrtFp(norm);
        if (s == null) {
            return null;
        }
        BigInteger inv2 = SM9PureMath.P.add(BigInteger.ONE).shiftRight(1);
        for (BigInteger signS : new BigInteger[]{s, SM9PureMath.fpNeg(s)}) {
            BigInteger y0Sq = SM9PureMath.fpMul(SM9PureMath.fpAdd(a0, signS), inv2);
            BigInteger y0 = sqrtFp(y0Sq);
            if (y0 != null && y0.signum() != 0) {
                BigInteger y1 = SM9PureMath.fpMul(a1, SM9PureMath.fpDbl(y0).modInverse(SM9PureMath.P));
                Fp2 cand = new Fp2(y0, y1);
                if (cand.sqr().equ(val)) {
                    return cand;
                }
            }
        }
        return null;
    }

    /** p ≡ 5 (mod 8) 上的 Atkin 平方根公式。 */
    private static BigInteger sqrtFp(BigInteger a) {
        if (a.signum() == 0) {
            return BigInteger.ZERO;
        }
        BigInteger p = SM9PureMath.P;
        BigInteger exp = p.subtract(BigInteger.valueOf(5L)).shiftRight(3);
        BigInteger twoA = SM9PureMath.fpDbl(a);
        BigInteger v = twoA.modPow(exp, p);
        BigInteger i = SM9PureMath.fpMul(twoA, SM9PureMath.fpSqr(v));
        BigInteger root = SM9PureMath.fpMul(SM9PureMath.fpMul(a, v), SM9PureMath.fpSub(i, BigInteger.ONE));
        return SM9PureMath.fpSqr(root).equals(a) ? root : null;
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
