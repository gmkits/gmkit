package cn.gmkit;

import cn.gmkit.core.GmkitException;
import cn.gmkit.core.HexCodec;
import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.core.SM2SignatureInputFormat;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2KeyPair;
import cn.gmkit.sm2.SM2Signatures;
import cn.gmkit.sm2.SM2Util;
import cn.gmkit.sm3.SM3Util;
import cn.gmkit.sm4.SM4CipherResult;
import cn.gmkit.sm4.SM4Options;
import cn.gmkit.sm4.SM4Util;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.security.Provider;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * G06 (#27): 固定种子畸形输入负向回归与独立 JCA Oracle 差分测试。
 */
@Timeout(300)
class MalformedAndDifferentialTest {

    private static final int BASE_SEED = parseSeed(System.getenv("GMKIT_FUZZ_SEED"), 0x20261230);
    private static final int SAMPLE_COUNT = "1".equals(System.getenv("GMKIT_DEEP_FUZZ")) ? 2000 : 200;
    private static final int MAX_INPUT_BYTES = 1024 * 1024;
    private static final long MAX_CASE_NANOS = 5_000_000_000L;
    private static final Provider BC_ORACLE = new BouncyCastleProvider();

    private static int parseSeed(String raw, int fallback) {
        if (raw == null || raw.trim().isEmpty()) return fallback;
        String cleaned = raw.trim().toLowerCase();
        return cleaned.startsWith("0x")
            ? Integer.parseUnsignedInt(cleaned.substring(2), 16)
            : Integer.parseUnsignedInt(cleaned);
    }

    private static final class SeededRng {
        private int state;

        SeededRng(int seed) {
            this.state = seed;
        }

        int nextUint32() {
            state += 0x9e3779b9;
            int z = state;
            z = (z ^ (z >>> 16)) * 0x85ebca6b;
            z = (z ^ (z >>> 13)) * 0xc2b2ae35;
            return z ^ (z >>> 16);
        }

        int nextInt(int bound) {
            return Integer.remainderUnsigned(nextUint32(), bound);
        }

        byte[] nextBytes(int length) {
            if (length < 0 || length > MAX_INPUT_BYTES) {
                throw new IllegalArgumentException("Input length exceeds 1 MiB safety bound: " + length);
            }
            byte[] out = new byte[length];
            for (int i = 0; i < length; i += 4) {
                int word = nextUint32();
                out[i] = (byte) (word & 0xff);
                if (i + 1 < length) out[i + 1] = (byte) ((word >>> 8) & 0xff);
                if (i + 2 < length) out[i + 2] = (byte) ((word >>> 16) & 0xff);
                if (i + 3 < length) out[i + 3] = (byte) ((word >>> 24) & 0xff);
            }
            return out;
        }

        byte[] nextValidRawSignature64() {
            byte[] raw = nextBytes(64);
            raw[0] &= 0x7f;
            raw[31] |= 0x01;
            raw[32] &= 0x7f;
            raw[63] |= 0x01;
            return raw;
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void runBounded(String category, int index, int seed, String preview, ThrowingRunnable body) {
        long start = System.nanoTime();
        try {
            body.run();
        } catch (Throwable ex) {
            throw new AssertionError(
                String.format("[%s#%d] seed=0x%08x input=%s: %s", category, index, seed, preview, ex.getMessage()),
                ex);
        }
        long elapsed = System.nanoTime() - start;
        if (elapsed > MAX_CASE_NANOS) {
            throw new AssertionError(String.format(
                "[%s#%d] seed=0x%08x input=%s exceeded 5000ms (%.1fms)",
                category, index, seed, preview, elapsed / 1_000_000.0));
        }
    }

    @Test
    void category1Asn1DerLengthAndIntegerMalformedInputsAreRejected() {
        assertTrue(SAMPLE_COUNT == 200 || SAMPLE_COUNT == 2000);
        String[] fixedInvalidHex = {
            "3106020101020101",
            "30800201010201010000",
            "308106020101020101",
            "3006020180020101",
            "300702020001020101",
            "30080203000080020101",
            "3006020101020101ff",
            "3003020101",
            "3009020101020101020101",
            "3006020100020101",
            "3006020101020100"
        };
        for (String badHex : fixedInvalidHex) {
            byte[] bytes = HexCodec.decodeStrict(badHex, "badDer");
            assertThrows(GmkitException.class, () -> SM2Signatures.derToRaw(bytes), "Fixed bad DER must fail: " + badHex);
        }

        SeededRng rng = new SeededRng(BASE_SEED ^ 0x11111111);
        for (int i = 0; i < SAMPLE_COUNT; i++) {
            byte[] raw = rng.nextValidRawSignature64();
            byte[] validDer = SM2Signatures.rawToDer(raw);
            final int idx = i;
            runBounded("DER", idx, BASE_SEED, HexCodec.encode(validDer), () -> {
                assertArrayEquals(raw, SM2Signatures.derToRaw(validDer));

                int mutation = idx % 5;
                final byte[] mutated;
                if (mutation == 0) {
                    int cut = 1 + rng.nextInt(Math.min(6, validDer.length - 1));
                    mutated = Arrays.copyOf(validDer, validDer.length - cut);
                } else if (mutation == 1) {
                    byte[] extra = rng.nextBytes(1 + rng.nextInt(8));
                    mutated = Arrays.copyOf(validDer, validDer.length + extra.length);
                    System.arraycopy(extra, 0, mutated, validDer.length, extra.length);
                } else if (mutation == 2) {
                    mutated = Arrays.copyOf(validDer, validDer.length);
                    mutated[1] = (byte) ((mutated[1] + 1) & 0xff);
                } else if (mutation == 3) {
                    mutated = Arrays.copyOf(validDer, validDer.length);
                    mutated[2] = 0x04;
                } else {
                    int rLen = validDer[3] & 0xff;
                    mutated = new byte[validDer.length + 2];
                    mutated[0] = 0x30;
                    mutated[1] = (byte) ((validDer[1] & 0xff) + 2);
                    mutated[2] = 0x02;
                    mutated[3] = (byte) (rLen + 2);
                    mutated[4] = 0x00;
                    mutated[5] = 0x00;
                    System.arraycopy(validDer, 4, mutated, 6, validDer.length - 4);
                }
                assertThrows(GmkitException.class, () -> SM2Signatures.derToRaw(mutated));
            });
        }
    }

    @Test
    void category2Sm2PointAndCiphertextLayoutsRejectMalformedInputs() {
        SM2 sm2 = new SM2();
        SM2KeyPair pair = sm2.generateKeyPair();
        String pubHex = pair.publicKey();
        String priHex = pair.privateKey();

        String[] fixedBadPoints = {
            "01" + pubHex.substring(2),
            "05" + pubHex.substring(2, 66),
            "04" + repeat("00", 64),
            "04" + repeat("ff", 64)
        };
        for (String badPub : fixedBadPoints) {
            assertThrows(GmkitException.class, () -> SM2Util.compressPublicKey(badPub));
            assertThrows(GmkitException.class, () -> SM2Util.decompressPublicKey(badPub));
        }

        SeededRng rng = new SeededRng(BASE_SEED ^ 0x22222222);

        for (int i = 0; i < SAMPLE_COUNT; i++) {
            SM2CipherMode mode = (i % 2 == 0) ? SM2CipherMode.C1C3C2 : SM2CipherMode.C1C2C3;
            byte[] msg = rng.nextBytes(1 + rng.nextInt(96));
            byte[] cipher = sm2.encrypt(pubHex, msg, mode);
            final int idx = i;

            runBounded("SM2", idx, BASE_SEED, HexCodec.encode(Arrays.copyOf(cipher, Math.min(20, cipher.length))), () -> {
                assertArrayEquals(msg, sm2.decrypt(priHex, cipher, mode));

                int mutation = idx % 4;
                if (mutation == 0) {
                    byte[] tampered = Arrays.copyOf(cipher, cipher.length);
                    tampered[tampered.length - 1] ^= 0x01;
                    assertThrows(GmkitException.class, () -> sm2.decrypt(priHex, tampered, mode));
                } else if (mutation == 1) {
                    byte[] offCurve = Arrays.copyOf(cipher, cipher.length);
                    offCurve[64] ^= 0x01;
                    assertThrows(GmkitException.class, () -> sm2.decrypt(priHex, offCurve, mode));
                } else if (mutation == 2) {
                    byte[] truncated = Arrays.copyOf(cipher, 32 + rng.nextInt(60));
                    assertThrows(GmkitException.class, () -> sm2.decrypt(priHex, truncated, mode));
                } else {
                    byte[] fakePoint = new byte[65];
                    fakePoint[0] = 0x04;
                    System.arraycopy(rng.nextBytes(64), 0, fakePoint, 1, 64);
                    assertThrows(GmkitException.class, () -> SM2Util.compressPublicKey(HexCodec.encode(fakePoint)));
                    byte[] garbageDer = rng.nextBytes(70);
                    garbageDer[0] = 0x30;
                    assertFalse(sm2.verify(pubHex, msg, HexCodec.encode(garbageDer), null));
                }
            });
        }
    }

    @Test
    void category3Sm4PaddingAndBlockBoundariesRejectMalformedInputs() {
        SeededRng rng = new SeededRng(BASE_SEED ^ 0x33333333);
        byte[] key = rng.nextBytes(16);
        byte[] iv = rng.nextBytes(16);

        assertThrows(GmkitException.class, () -> SM4Util.encrypt(new byte[15], new byte[16], null));
        assertThrows(GmkitException.class, () -> SM4Util.encrypt(key, new byte[16],
            SM4Options.builder().mode(SM4CipherMode.CBC).iv(new byte[12]).build()));
        assertThrows(GmkitException.class, () -> SM4Util.decrypt(key, new byte[17],
            SM4Options.builder().mode(SM4CipherMode.ECB).padding(SM4Padding.PKCS7).build()));

        for (int i = 0; i < SAMPLE_COUNT; i++) {
            SM4CipherMode mode = (i % 2 == 0) ? SM4CipherMode.ECB : SM4CipherMode.CBC;
            int rawLen = 1 + rng.nextInt(120);
            byte[] nonAligned = rng.nextBytes(rawLen % 16 == 0 ? rawLen + 1 : rawLen);
            final int idx = i;

            runBounded("SM4-PAD", idx, BASE_SEED, "len=" + nonAligned.length, () -> {
                SM4Options pkcs7Opts = SM4Options.builder()
                    .mode(mode)
                    .padding(SM4Padding.PKCS7)
                    .iv(mode == SM4CipherMode.CBC ? iv : null)
                    .build();
                assertThrows(GmkitException.class, () -> SM4Util.decrypt(key, nonAligned, pkcs7Opts));

                byte[] badPlainBlock = rng.nextBytes(16);
                int variant = idx % 3;
                if (variant == 0) {
                    badPlainBlock[15] = 0x00;
                } else if (variant == 1) {
                    badPlainBlock[15] = (byte) (17 + rng.nextInt(200));
                } else {
                    badPlainBlock[15] = 0x04;
                    badPlainBlock[14] = 0x04;
                    badPlainBlock[13] = 0x02;
                }
                SM4Options noPadOpts = SM4Options.builder()
                    .mode(mode)
                    .padding(SM4Padding.NONE)
                    .iv(mode == SM4CipherMode.CBC ? iv : null)
                    .build();
                byte[] forgedCipher = SM4Util.encrypt(key, badPlainBlock, noPadOpts).ciphertext();
                assertThrows(GmkitException.class, () -> SM4Util.decrypt(key, forgedCipher, pkcs7Opts));
            });
        }
    }

    @Test
    void category4Sm4AeadParameterBoundsAndTamperRejection() {
        SeededRng rng = new SeededRng(BASE_SEED ^ 0x44444444);
        byte[] key = rng.nextBytes(16);

        assertThrows(GmkitException.class, () -> SM4Util.encrypt(key, new byte[4],
            SM4Options.builder().mode(SM4CipherMode.GCM).padding(SM4Padding.NONE).iv(new byte[11]).build()));
        assertThrows(GmkitException.class, () -> SM4Util.encrypt(key, new byte[4],
            SM4Options.builder().mode(SM4CipherMode.CCM).padding(SM4Padding.NONE).iv(new byte[6]).build()));
        assertThrows(GmkitException.class, () -> SM4Util.encrypt(key, new byte[4],
            SM4Options.builder().mode(SM4CipherMode.CCM).padding(SM4Padding.NONE).iv(new byte[14]).build()));
        assertThrows(GmkitException.class, () -> SM4Util.encrypt(key, new byte[4],
            SM4Options.builder().mode(SM4CipherMode.CCM).padding(SM4Padding.NONE).iv(new byte[7]).tagLength(15).build()));

        int[] ccmTags = {4, 6, 8, 10, 12, 14, 16};
        int[] gcmTags = {12, 13, 14, 15, 16};

        for (int i = 0; i < SAMPLE_COUNT; i++) {
            boolean isGcm = (i % 2 == 0);
            SM4CipherMode mode = isGcm ? SM4CipherMode.GCM : SM4CipherMode.CCM;
            int nonceLen = isGcm ? 12 : (7 + rng.nextInt(7));
            int tagLength = isGcm ? gcmTags[rng.nextInt(gcmTags.length)] : ccmTags[rng.nextInt(ccmTags.length)];
            byte[] nonce = rng.nextBytes(nonceLen);
            byte[] plain = rng.nextBytes(rng.nextInt(160));
            byte[] aad = rng.nextBytes(rng.nextInt(64));

            SM4Options encOpts = SM4Options.builder()
                .mode(mode).padding(SM4Padding.NONE).iv(nonce).aad(aad).tagLength(tagLength).build();
            SM4CipherResult res = SM4Util.encrypt(key, plain, encOpts);
            final int idx = i;

            runBounded("SM4-AEAD", idx, BASE_SEED, mode + ":nonce=" + nonceLen, () -> {
                SM4Options decOpts = SM4Options.builder()
                    .mode(mode).padding(SM4Padding.NONE).iv(nonce).aad(aad).tagLength(tagLength).tag(res.tag()).build();
                assertArrayEquals(plain, SM4Util.decrypt(key, res.ciphertext(), decOpts));

                int target = idx % 3;
                if (target == 0 || res.ciphertext().length == 0) {
                    byte[] badTag = Arrays.copyOf(res.tag(), res.tag().length);
                    badTag[rng.nextInt(badTag.length)] ^= (byte) (1 << rng.nextInt(8));
                    SM4Options badOpts = SM4Options.builder()
                        .mode(mode).padding(SM4Padding.NONE).iv(nonce).aad(aad).tagLength(tagLength).tag(badTag).build();
                    assertThrows(GmkitException.class, () -> SM4Util.decrypt(key, res.ciphertext(), badOpts));
                } else if (target == 1) {
                    byte[] badCipher = Arrays.copyOf(res.ciphertext(), res.ciphertext().length);
                    badCipher[rng.nextInt(badCipher.length)] ^= (byte) (1 << rng.nextInt(8));
                    assertThrows(GmkitException.class, () -> SM4Util.decrypt(key, badCipher, decOpts));
                } else {
                    byte[] badAad = Arrays.copyOf(aad, aad.length + 1);
                    badAad[aad.length] = (byte) 0x5a;
                    SM4Options badOpts = SM4Options.builder()
                        .mode(mode).padding(SM4Padding.NONE).iv(nonce).aad(badAad).tagLength(tagLength).tag(res.tag()).build();
                    assertThrows(GmkitException.class, () -> SM4Util.decrypt(key, res.ciphertext(), badOpts));
                }
            });
        }
    }

    @Test
    void category5IndependentJcaOracleDifferentialAndChunking() throws Exception {
        // 固定回归：SM4-GCM 4112 字节（257 块）跨 0xff 计数器进位与 JCA BouncyCastle 完全一致
        byte[] fixedKey = HexCodec.decodeStrict("01010101010101010101010101010101", "key");
        byte[] fixedNonce = HexCodec.decodeStrict("000102030405060708090a0b", "nonce");
        byte[] zero4112 = new byte[4112];
        Cipher gcmCarryOracle = Cipher.getInstance("SM4/GCM/NoPadding", BC_ORACLE);
        gcmCarryOracle.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(fixedKey, "SM4"), new GCMParameterSpec(128, fixedNonce));
        byte[] oracleOut = gcmCarryOracle.doFinal(zero4112);
        SM4CipherResult gmCarryOut = SM4Util.encrypt(fixedKey, zero4112,
            SM4Options.builder().mode(SM4CipherMode.GCM).padding(SM4Padding.NONE).iv(fixedNonce).tagLength(16).build());
        assertArrayEquals(Arrays.copyOf(oracleOut, 4112), gmCarryOut.ciphertext());
        assertArrayEquals(Arrays.copyOfRange(oracleOut, 4112, 4128), gmCarryOut.tag());

        SeededRng rng = new SeededRng(BASE_SEED ^ 0x55555555);
        SM4CipherMode[] modes = {
            SM4CipherMode.ECB,
            SM4CipherMode.CBC,
            SM4CipherMode.CTR,
            SM4CipherMode.CFB,
            SM4CipherMode.OFB,
            SM4CipherMode.GCM,
            SM4CipherMode.CCM
        };

        for (int i = 0; i < SAMPLE_COUNT; i++) {
            byte[] key = rng.nextBytes(16);
            byte[] data = rng.nextBytes(rng.nextInt(512));
            byte[] hmacKey = rng.nextBytes(1 + rng.nextInt(96));
            SM4CipherMode mode = modes[i % modes.length];
            final int idx = i;

            runBounded("JCA-DIFF", idx, BASE_SEED, mode + ":len=" + data.length, () -> {
                MessageDigest md = MessageDigest.getInstance("SM3", BC_ORACLE);
                int offset = 0;
                while (offset < data.length) {
                    int step = 1 + rng.nextInt(65);
                    int next = Math.min(data.length, offset + step);
                    md.update(data, offset, next - offset);
                    offset = next;
                }
                assertArrayEquals(md.digest(), SM3Util.digest(data));

                Mac mac = Mac.getInstance("HMac-SM3", BC_ORACLE);
                mac.init(new SecretKeySpec(hmacKey, "HMac-SM3"));
                assertArrayEquals(mac.doFinal(data), SM3Util.hmac(hmacKey, data));

                SecretKeySpec keySpec = new SecretKeySpec(key, "SM4");
                if (mode == SM4CipherMode.GCM || mode == SM4CipherMode.CCM) {
                    byte[] nonce = rng.nextBytes(12);
                    byte[] aad = rng.nextBytes(rng.nextInt(48));
                    String jcaTransform = mode == SM4CipherMode.GCM ? "SM4/GCM/NoPadding" : "SM4/CCM/NoPadding";
                    Cipher jca = Cipher.getInstance(jcaTransform, BC_ORACLE);
                    jca.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, nonce));
                    if (aad.length > 0) jca.updateAAD(aad);
                    byte[] combined = jca.doFinal(data);
                    byte[] expectedCipher = Arrays.copyOf(combined, combined.length - 16);
                    byte[] expectedTag = Arrays.copyOfRange(combined, combined.length - 16, combined.length);

                    SM4CipherResult gm = SM4Util.encrypt(key, data, SM4Options.builder()
                        .mode(mode).padding(SM4Padding.NONE).iv(nonce).aad(aad).tagLength(16).build());
                    assertArrayEquals(expectedCipher, gm.ciphertext());
                    assertArrayEquals(expectedTag, gm.tag());
                } else {
                    boolean usesPkcs7 = (mode == SM4CipherMode.ECB || mode == SM4CipherMode.CBC);
                    byte[] iv = mode == SM4CipherMode.ECB ? null : rng.nextBytes(16);
                    String jcaTransform = "SM4/" + mode.name() + (usesPkcs7 ? "/PKCS7Padding" : "/NoPadding");
                    Cipher jca = Cipher.getInstance(jcaTransform, BC_ORACLE);
                    if (iv == null) jca.init(Cipher.ENCRYPT_MODE, keySpec);
                    else jca.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(iv));
                    byte[] expectedCipher = jca.doFinal(data);

                    SM4CipherResult gm = SM4Util.encrypt(key, data, SM4Options.builder()
                        .mode(mode)
                        .padding(usesPkcs7 ? SM4Padding.PKCS7 : SM4Padding.NONE)
                        .iv(iv)
                        .build());
                    assertArrayEquals(expectedCipher, gm.ciphertext());
                }
            });
        }
    }

    private static String repeat(String unit, int times) {
        StringBuilder sb = new StringBuilder(unit.length() * times);
        for (int i = 0; i < times; i++) sb.append(unit);
        return sb.toString();
    }
}
