package cn.gmkit;

import cn.gmkit.aead.AesGcm;
import cn.gmkit.aead.ChaCha20Poly1305;
import cn.gmkit.aead.XChaCha20Poly1305;
import cn.gmkit.core.HexCodec;
import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.hash.Sha2;
import cn.gmkit.hash.Sha3;
import cn.gmkit.hybrid.HybridKem;
import cn.gmkit.hybrid.HybridKemSuite;
import cn.gmkit.hybrid.HybridSeal;
import cn.gmkit.kdf.Argon2id;
import cn.gmkit.kdf.Argon2idOptions;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.kdf.HkdfHash;
import cn.gmkit.pqc.ByteKeyPair;
import cn.gmkit.pqc.KemEncapsulation;
import cn.gmkit.pqc.MlDsa;
import cn.gmkit.pqc.MlDsaVariant;
import cn.gmkit.pqc.MlKem;
import cn.gmkit.pqc.MlKemVariant;
import cn.gmkit.pqc.X25519;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2KeyExchangeOptions;
import cn.gmkit.sm2.SM2KeyExchangeResult;
import cn.gmkit.sm2.SM2Util;
import cn.gmkit.sm3.SM3Util;
import cn.gmkit.sm4.SM4CipherResult;
import cn.gmkit.sm4.SM4Options;
import cn.gmkit.sm4.SM4Util;
import cn.gmkit.test.Vectors;
import cn.gmkit.test.InteropSchema;
import cn.gmkit.zuc.ZUC;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

/**
 * 跨语言互通向量测试：读取根 {@code /vectors/interop.json}，
 * 校验 Java 与 TypeScript 实现产生相同的字节级输出。
 *
 * <p>共享向量属于发版门禁：文件缺失、结构错误、未知操作或零匹配用例都必须失败，
 * 不允许通过跳过用例产生假绿结果。
 */
class InteropComplianceTest {

    @Test
    void sharedVectorSetIsNonEmptyUniqueAndSupported() throws Exception {
        assertFalse(cases(loadRoot()).isEmpty(), "Shared vectors must not be empty");
    }

    @TestFactory
    Collection<DynamicTest> sharedValidationRegressions() throws Exception {
        Map<String, Object> corpus = loadObject("/vectors/interop-validation.json");
        List<?> regressions = (List<?>) corpus.get("tests");
        assertFalse(regressions.isEmpty(), "Shared validation regressions must not be empty");
        List<DynamicTest> tests = new ArrayList<>();
        for (Object item : regressions) {
            @SuppressWarnings("unchecked")
            Map<String, Object> regression = (Map<String, Object>) item;
            tests.add(dynamicTest("shared validation: " + requiredString(regression, "name"), () -> {
                Object vectors = Vectors.load("/vectors/interop.json");
                Object schema = Vectors.load("/vectors/interop.schema.json");
                for (Object entry : (List<?>) regression.get("changes")) {
                    @SuppressWarnings("unchecked")
                    Map<String, Object> change = (Map<String, Object>) entry;
                    if ("schema".equals(change.get("target"))) schema = applyValidationChange(schema, change);
                    else vectors = applyValidationChange(vectors, change);
                }
                final Object candidate = vectors;
                @SuppressWarnings("unchecked")
                final Map<String, Object> constraints = (Map<String, Object>) schema;
                if (Boolean.TRUE.equals(regression.get("valid"))) {
                    assertDoesNotThrow(() -> InteropSchema.validate(candidate, constraints),
                        requiredString(regression, "name"));
                } else {
                    assertThrows(RuntimeException.class, () -> InteropSchema.validate(candidate, constraints),
                        requiredString(regression, "name"));
                }
            }));
        }
        return tests;
    }

    @SuppressWarnings("unchecked")
    private static Object applyValidationChange(Object root, Map<String, Object> change) {
        Object parent = root;
        if (change.containsKey("caseId")) {
            parent = null;
            for (Map<String, Object> vector : cases((Map<String, Object>) root)) {
                if (change.get("caseId").equals(vector.get("id"))) parent = vector;
            }
            if (parent == null) throw new IllegalStateException("Unknown regression case: " + change.get("caseId"));
        }
        List<?> path = (List<?>) change.get("path");
        if (path.isEmpty()) return change.get("value");
        for (Object field : path.subList(0, path.size() - 1)) {
            parent = parent instanceof List
                ? ((List<?>) parent).get(((Number) field).intValue())
                : ((Map<String, Object>) parent).get((String) field);
            if (parent == null) throw new IllegalStateException("Invalid regression path: " + path);
        }
        Object field = path.get(path.size() - 1);
        if (parent instanceof List) {
            ((List<Object>) parent).set(((Number) field).intValue(), change.get("value"));
        } else if (Boolean.TRUE.equals(change.get("remove"))) {
            ((Map<String, Object>) parent).remove((String) field);
        } else {
            ((Map<String, Object>) parent).put((String) field, change.get("value"));
        }
        return root;
    }

    @TestFactory
    Collection<DynamicTest> sm3DigestVectorsMatchTypeScript() throws Exception {
        return iterate("SM3", "digest", vector -> {
            String id = requiredString(vector, "id");
            String input = requiredString(vector, "input");
            String expectedHex = expectedString(vector, "hex");
            return dynamicTest(id, () -> {
                String actualHex = SM3Util.digestHex(input.getBytes(StandardCharsets.UTF_8));
                assertHexEquals(expectedHex, actualHex, "SM3 digest mismatch: " + id);
            });
        });
    }

    @TestFactory
    Collection<DynamicTest> sm4EncryptVectorsMatchTypeScript() throws Exception {
        return iterate("SM4", "encrypt", vector -> {
            String id = requiredString(vector, "id");
            String mode = requiredString(vector, "mode");
            String padding = requiredString(vector, "padding");
            String keyHex = requiredString(vector, "keyHex");
            String ivHex = optionalString(vector, "ivHex");
            String aadHex = optionalString(vector, "aadHex");
            Object tagLenObj = vector.get("tagLength");
            Integer tagLength = tagLenObj instanceof Number ? ((Number) tagLenObj).intValue() : null;
            String inputHex = optionalString(vector, "inputHex");
            String inputText = inputHex == null ? requiredString(vector, "input") : null;
            String expectedCipherHex = requiredAllowEmptyString(requiredMap(vector, "expected"), "cipherHex");
            String expectedTagHex = optionalString(requiredMap(vector, "expected"), "tagHex");

            SM4CipherMode cipherMode = SM4CipherMode.valueOf(mode);
            SM4Padding sm4Padding = SM4Padding.valueOf(padding);
            boolean isAead = cipherMode == SM4CipherMode.GCM || cipherMode == SM4CipherMode.CCM;

            return dynamicTest(id, () -> {
                byte[] key = HexCodec.decodeStrict(keyHex, "sm4.keyHex");
                byte[] data = inputHex != null
                    ? (inputHex.isEmpty() ? new byte[0] : HexCodec.decodeStrict(inputHex, "sm4.inputHex"))
                    : inputText.getBytes(StandardCharsets.UTF_8);
                byte[] iv = ivHex != null ? HexCodec.decodeStrict(ivHex, "sm4.ivHex") : null;
                byte[] aad = aadHex != null ? HexCodec.decodeStrict(aadHex, "sm4.aadHex") : null;

                SM4Options.Builder options = SM4Options.builder().mode(cipherMode).padding(sm4Padding);
                if (iv != null) options.iv(iv);
                if (aad != null) options.aad(aad);
                if (tagLength != null) options.tagLength(tagLength);

                SM4CipherResult result = SM4Util.encrypt(key, data, options.build());
                assertHexEquals(expectedCipherHex, HexCodec.encode(result.ciphertext()),
                    "SM4 " + mode + "/" + padding + " cipher mismatch: " + id);

                if (isAead) {
                    byte[] tag = result.tag();
                    assertHexEquals(expectedTagHex, HexCodec.encode(tag),
                        "SM4 " + mode + " tag mismatch: " + id);

                    SM4Options decryptOpts = SM4Options.builder()
                        .mode(cipherMode)
                        .padding(sm4Padding)
                        .iv(iv)
                        .aad(aad)
                        .tagLength(tagLength)
                        .tag(tag)
                        .build();
                    assertArrayEquals(data, SM4Util.decrypt(key, result.ciphertext(), decryptOpts),
                        "SM4 AEAD round-trip mismatch: " + id);

                    byte[] tamperedTag = Arrays.copyOf(tag, tag.length);
                    tamperedTag[0] ^= 0x01;
                    SM4Options badTagOpts = SM4Options.builder()
                        .mode(cipherMode).padding(sm4Padding).iv(iv).aad(aad).tagLength(tagLength).tag(tamperedTag).build();
                    assertThrows(RuntimeException.class, () -> SM4Util.decrypt(key, result.ciphertext(), badTagOpts),
                        "Tampered AEAD tag must be rejected: " + id);

                    if (result.ciphertext().length > 0) {
                        byte[] tamperedCipher = Arrays.copyOf(result.ciphertext(), result.ciphertext().length);
                        tamperedCipher[tamperedCipher.length - 1] ^= 0x01;
                        assertThrows(RuntimeException.class, () -> SM4Util.decrypt(key, tamperedCipher, decryptOpts),
                            "Tampered AEAD ciphertext must be rejected: " + id);
                    }

                    byte[] baseAad = aad != null ? aad : new byte[0];
                    byte[] tamperedAad = Arrays.copyOf(baseAad, baseAad.length + 1);
                    tamperedAad[tamperedAad.length - 1] = (byte) 0xff;
                    SM4Options badAadOpts = SM4Options.builder()
                        .mode(cipherMode).padding(sm4Padding).iv(iv).aad(tamperedAad).tagLength(tagLength).tag(tag).build();
                    assertThrows(RuntimeException.class, () -> SM4Util.decrypt(key, result.ciphertext(), badAadOpts),
                        "Tampered AEAD AAD must be rejected: " + id);
                } else {
                    assertArrayEquals(data, SM4Util.decrypt(key, result.ciphertext(), options.build()),
                        "SM4 decrypt mismatch: " + id);
                }
            });
        });
    }

    @Test
    void zucNonByteAlignedTailBitsAndParameterBoundariesMatchTypeScript() throws Exception {
        Map<String, Object> std577 = null;
        for (Map<String, Object> vector : cases(loadRoot())) {
            if ("zuc-eia3-3gpp-577-bit".equals(vector.get("id"))) {
                std577 = vector;
                break;
            }
        }
        if (std577 == null) throw new IllegalStateException("Missing zuc-eia3-3gpp-577-bit standard vector");

        String keyHex = requiredString(std577, "keyHex");
        long countLong = ((Number) std577.get("count")).longValue();
        int count = (int) countLong;
        int bearer = requiredInt(std577, "bearer");
        int direction = requiredInt(std577, "direction");
        byte[] fullBytes = HexCodec.decodeStrict(requiredString(std577, "inputHex"), "eia3 577-bit");

        byte[] dirtyTail = Arrays.copyOf(fullBytes, 73);
        dirtyTail[72] = (byte) ((dirtyTail[72] & 0x80) | 0x7f);
        assertHexEquals("fae8ff0b", ZUC.eia3(keyHex, count, bearer, direction, dirtyTail, 577),
            "Unused trailing bits in byte 72 must not affect 577-bit EIA3 MAC");

        byte[] flippedValidBit = Arrays.copyOf(fullBytes, 73);
        flippedValidBit[72] ^= (byte) 0x80;
        assertNotEquals("fae8ff0b", ZUC.eia3(keyHex, count, bearer, direction, flippedValidBit, 577).toLowerCase(),
            "Flipping valid bit 576 must change EIA3 MAC");

        for (int badBearer : new int[]{-1, 32}) {
            assertThrows(RuntimeException.class, () -> ZUC.eia3(keyHex, count, badBearer, 0, dirtyTail, 577));
            assertThrows(RuntimeException.class, () -> ZUC.eea3Encrypt(keyHex, count, badBearer, 0, dirtyTail, 577));
        }
        for (int badDir : new int[]{-1, 2}) {
            assertThrows(RuntimeException.class, () -> ZUC.eia3(keyHex, count, 0, badDir, dirtyTail, 577));
            assertThrows(RuntimeException.class, () -> ZUC.eea3Encrypt(keyHex, count, 0, badDir, dirtyTail, 577));
        }
        byte[] truncated72 = Arrays.copyOf(fullBytes, 72);
        assertThrows(RuntimeException.class, () -> ZUC.eia3(keyHex, count, bearer, direction, truncated72, 577));
    }

    @TestFactory
    Collection<DynamicTest> zucVectorsMatchTypeScript() throws Exception {
        Map<String, Object> root = loadRoot();
        Map<String, Object> defaults = requiredMap(root, "defaults");
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> vector : cases(root)) {
            if (!"ZUC".equals(vector.get("algo"))) {
                continue;
            }
            String id = requiredString(vector, "id");
            String op = requiredString(vector, "op");
            String keyHex = stringOr(optionalString(vector, "keyHex"), requiredString(defaults, "zucKeyHex"));
            String ivHex = stringOr(optionalString(vector, "ivHex"), requiredString(defaults, "zucIvHex"));
            tests.add(zucTest(id, op, vector, keyHex, ivHex));
        }
        requireTests("ZUC", tests);
        return tests;
    }

    @TestFactory
    Collection<DynamicTest> sm2VectorsMatchTypeScript() throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> vector : cases(loadRoot())) {
            if (!"SM2".equals(vector.get("algo"))) {
                continue;
            }
            String id = requiredString(vector, "id");
            String op = requiredString(vector, "op");
            if ("encrypt".equals(op)) {
                String publicKeyHex = requiredString(vector, "publicKeyHex");
                String privateKeyHex = requiredString(vector, "privateKeyHex");
                String input = requiredString(vector, "input");
                SM2CipherMode mode = SM2CipherMode.valueOf(requiredString(vector, "mode"));
                String expectedPlain = expectedString(vector, "plain");
                tests.add(dynamicTest(id, () -> {
                    SM2 sm2 = new SM2();
                    String cipherHex = sm2.encryptHex(publicKeyHex, input, mode);
                    assertEquals(expectedPlain, sm2.decryptToUtf8(privateKeyHex, cipherHex, mode),
                        "SM2 decrypt mismatch: " + id);
                }));
                continue;
            }
            if ("sign".equals(op)) {
                String publicKeyHex = requiredString(vector, "publicKeyHex");
                String privateKeyHex = requiredString(vector, "privateKeyHex");
                String input = requiredString(vector, "input");
                boolean expectedVerify = expectedBoolean(vector, "verify");
                tests.add(dynamicTest(id, () -> {
                    SM2 sm2 = new SM2();
                    String signature = sm2.signHex(privateKeyHex, input, null);
                    assertEquals(expectedVerify, sm2.verify(publicKeyHex, input, signature, null),
                        "SM2 verify mismatch: " + id);
                }));
                continue;
            }
            if ("key-exchange".equals(op)) {
                tests.add(sm2KeyExchangeTest(id, vector));
                continue;
            }
            throw new IllegalStateException("不受支持的 SM2 共享向量操作: " + op + " (" + id + ")");
        }
        requireTests("SM2", tests);
        return tests;
    }

    private static DynamicTest sm2KeyExchangeTest(String id, Map<String, Object> vector) {
        String staticPrivateA = requiredString(vector, "initiatorStaticPrivateKeyHex");
        String ephemeralPrivateA = requiredString(vector, "initiatorEphemeralPrivateKeyHex");
        String staticPrivateB = requiredString(vector, "responderStaticPrivateKeyHex");
        String ephemeralPrivateB = requiredString(vector, "responderEphemeralPrivateKeyHex");
        String idA = requiredString(vector, "initiatorId");
        String idB = requiredString(vector, "responderId");
        int keyLengthBytes = requiredInt(vector, "keyLengthBytes");
        String expectedKey = expectedString(vector, "sharedKeyHex");
        String expectedS1 = expectedString(vector, "s1Hex");
        String expectedS2 = expectedString(vector, "s2Hex");
        return dynamicTest(id, () -> {
            String staticPublicA = SM2Util.getPublicKeyFromPrivateKey(staticPrivateA, false);
            String ephemeralPublicA = SM2Util.getPublicKeyFromPrivateKey(ephemeralPrivateA, false);
            String staticPublicB = SM2Util.getPublicKeyFromPrivateKey(staticPrivateB, false);
            String ephemeralPublicB = SM2Util.getPublicKeyFromPrivateKey(ephemeralPrivateB, false);
            SM2KeyExchangeResult responder = SM2Util.keyExchangeWithConfirmation(
                staticPrivateB,
                ephemeralPrivateB,
                staticPublicA,
                ephemeralPublicA,
                SM2KeyExchangeOptions.builder()
                    .initiator(false)
                    .keyBits(keyLengthBytes * 8)
                    .selfId(idB)
                    .peerId(idA)
                    .build());
            SM2KeyExchangeResult initiator = SM2Util.keyExchangeWithConfirmation(
                staticPrivateA,
                ephemeralPrivateA,
                staticPublicB,
                ephemeralPublicB,
                SM2KeyExchangeOptions.builder()
                    .initiator(true)
                    .keyBits(keyLengthBytes * 8)
                    .selfId(idA)
                    .peerId(idB)
                    .confirmationTag(responder.s1())
                    .build());

            assertHexEquals(expectedKey, HexCodec.encode(responder.key()), "SM2 shared key mismatch: " + id);
            assertHexEquals(expectedKey, HexCodec.encode(initiator.key()), "SM2 initiator key mismatch: " + id);
            assertHexEquals(expectedS1, HexCodec.encode(responder.s1()), "SM2 S1 mismatch: " + id);
            assertHexEquals(expectedS2, HexCodec.encode(responder.s2()), "SM2 responder S2 mismatch: " + id);
            assertHexEquals(expectedS2, HexCodec.encode(initiator.s2()), "SM2 initiator S2 mismatch: " + id);
        });
    }

    private static DynamicTest zucTest(String id, String op, Map<String, Object> vector,
            String keyHex, String ivHex) {
        if ("keystream".equals(op)) {
            int length = requiredInt(vector, "lengthBytes");
            String expected = expectedString(vector, "hex");
            return dynamicTest(id, () -> assertHexEquals(expected,
                ZUC.keystreamHex(keyHex, ivHex, length), "ZUC keystream mismatch: " + id));
        }
        if ("encrypt".equals(op)) {
            String input = requiredString(vector, "input");
            String expected = expectedString(vector, "cipherHex");
            return dynamicTest(id, () -> assertHexEquals(expected,
                ZUC.encryptHex(keyHex, ivHex, input), "ZUC encrypt mismatch: " + id));
        }
        if ("eea3".equals(op)) {
            String expected = expectedString(vector, "hex");
            return dynamicTest(id, () -> assertHexEquals(expected, ZUC.eea3(
                keyHex,
                requiredInt(vector, "count"),
                requiredInt(vector, "bearer"),
                requiredInt(vector, "direction"),
                requiredInt(vector, "bitLength")), "ZUC EEA3 mismatch: " + id));
        }
        if ("eea3-encrypt".equals(op)) {
            String expected = expectedString(vector, "cipherHex");
            String inputHex = requiredString(vector, "inputHex");
            return dynamicTest(id, () -> assertHexEquals(expected, HexCodec.encode(ZUC.eea3Encrypt(
                keyHex,
                requiredInt(vector, "count"),
                requiredInt(vector, "bearer"),
                requiredInt(vector, "direction"),
                HexCodec.decodeStrict(inputHex, "EEA3 message"),
                requiredInt(vector, "bitLength"))), "ZUC EEA3 encrypt mismatch: " + id));
        }
        if ("eia3".equals(op)) {
            String expected = expectedString(vector, "macHex");
            String inputHex = optionalString(vector, "inputHex");
            if (inputHex != null) {
                return dynamicTest(id, () -> assertHexEquals(expected, ZUC.eia3(
                    keyHex,
                    requiredInt(vector, "count"),
                    requiredInt(vector, "bearer"),
                    requiredInt(vector, "direction"),
                    HexCodec.decodeStrict(inputHex, "EIA3 message"),
                    requiredInt(vector, "bitLength")), "ZUC EIA3 mismatch: " + id));
            }
            String input = requiredString(vector, "input");
            return dynamicTest(id, () -> assertHexEquals(expected, ZUC.eia3(
                keyHex,
                requiredInt(vector, "count"),
                requiredInt(vector, "bearer"),
                requiredInt(vector, "direction"),
                input), "ZUC EIA3 mismatch: " + id));
        }
        throw new IllegalStateException("不受支持的 ZUC 共享向量操作: " + op + " (" + id + ")");
    }

    @TestFactory
    Collection<DynamicTest> modernAeadVectorsMatchTypeScript() throws Exception {
        return iterate("AEAD", "aead-seal", vector -> {
            String id = requiredString(vector, "id");
            String cipher = requiredString(vector, "cipher");
            byte[] key = HexCodec.decodeStrict(requiredString(vector, "keyHex"), "aead.keyHex");
            byte[] nonce = HexCodec.decodeStrict(requiredString(vector, "nonceHex"), "aead.nonceHex");
            byte[] aad = HexCodec.decodeStrict(requiredString(vector, "aadHex"), "aead.aadHex");
            byte[] pt = HexCodec.decodeStrict(requiredAllowEmptyString(vector, "inputHex"), "aead.inputHex");
            String expectedSealedHex = expectedString(vector, "sealedHex");
            return dynamicTest(id, () -> {
                byte[] sealed;
                byte[] opened;
                if ("AES-256-GCM".equals(cipher)) {
                    sealed = AesGcm.seal(key, nonce, pt, aad);
                    opened = AesGcm.open(key, nonce, sealed, aad);
                } else if ("CHACHA20-POLY1305".equals(cipher)) {
                    sealed = ChaCha20Poly1305.seal(key, nonce, pt, aad);
                    opened = ChaCha20Poly1305.open(key, nonce, sealed, aad);
                } else if ("XCHACHA20-POLY1305".equals(cipher)) {
                    sealed = XChaCha20Poly1305.seal(key, nonce, pt, aad);
                    opened = XChaCha20Poly1305.open(key, nonce, sealed, aad);
                } else {
                    throw new IllegalStateException("Unknown AEAD cipher: " + cipher);
                }
                assertHexEquals(expectedSealedHex, HexCodec.encode(sealed), "AEAD sealed mismatch: " + id);
                assertArrayEquals(pt, opened, "AEAD round-trip mismatch: " + id);
            });
        });
    }

    @TestFactory
    Collection<DynamicTest> sha3AndShakeVectorsMatchTypeScript() throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        tests.addAll(iterate("SHA3", "digest", vector -> {
            String id = requiredString(vector, "id");
            String variant = requiredString(vector, "variant");
            byte[] input = requiredString(vector, "input").getBytes(StandardCharsets.UTF_8);
            String expectedHex = expectedString(vector, "hex");
            return dynamicTest(id, () -> {
                String actualHex = "SHA3-256".equals(variant)
                    ? Sha3.sha3_256Hex(input)
                    : ("SHA3-384".equals(variant) ? Sha3.sha3_384Hex(input) : Sha3.sha3_512Hex(input));
                assertHexEquals(expectedHex, actualHex, "SHA3 mismatch: " + id);
            });
        }));
        tests.addAll(iterate("SHA3", "xof", vector -> {
            String id = requiredString(vector, "id");
            String variant = requiredString(vector, "variant");
            byte[] input = requiredString(vector, "input").getBytes(StandardCharsets.UTF_8);
            int outputLength = requiredInt(vector, "outputLength");
            String expectedHex = expectedString(vector, "hex");
            return dynamicTest(id, () -> {
                byte[] out = "SHAKE128".equals(variant)
                    ? Sha3.shake128(input, outputLength)
                    : Sha3.shake256(input, outputLength);
                assertHexEquals(expectedHex, HexCodec.encode(out), "SHAKE mismatch: " + id);
            });
        }));
        return tests;
    }

    @TestFactory
    Collection<DynamicTest> modernKdfVectorsMatchTypeScript() throws Exception {
        return iterate("KDF", "derive", vector -> {
            String id = requiredString(vector, "id");
            String kdf = requiredString(vector, "kdf");
            String expectedHex = expectedString(vector, "hex");
            return dynamicTest(id, () -> {
                if ("HKDF".equals(kdf)) {
                    HkdfHash hash = HkdfHash.valueOf(requiredString(vector, "hash"));
                    byte[] ikm = HexCodec.decodeStrict(requiredString(vector, "ikmHex"), "hkdf.ikmHex");
                    byte[] salt = HexCodec.decodeStrict(requiredString(vector, "saltHex"), "hkdf.saltHex");
                    byte[] info = HexCodec.decodeStrict(requiredString(vector, "infoHex"), "hkdf.infoHex");
                    int length = requiredInt(vector, "length");
                    assertHexEquals(expectedHex, HexCodec.encode(Hkdf.derive(hash, ikm, salt, info, length)), "HKDF mismatch: " + id);
                } else if ("ARGON2ID".equals(kdf)) {
                    byte[] password = requiredString(vector, "password").getBytes(StandardCharsets.UTF_8);
                    byte[] salt = HexCodec.decodeStrict(requiredString(vector, "saltHex"), "argon2.saltHex");
                    byte[] secret = HexCodec.decodeStrict(requiredString(vector, "secretHex"), "argon2.secretHex");
                    byte[] ad = HexCodec.decodeStrict(requiredString(vector, "associatedDataHex"), "argon2.adHex");
                    Argon2idOptions opts = Argon2idOptions.builder()
                        .timeCost(requiredInt(vector, "timeCost"))
                        .memoryCostKiB(requiredInt(vector, "memoryCostKiB"))
                        .parallelism(requiredInt(vector, "parallelism"))
                        .tagLength(requiredInt(vector, "tagLength"))
                        .secret(secret)
                        .associatedData(ad)
                        .build();
                    assertHexEquals(expectedHex, HexCodec.encode(Argon2id.derive(password, salt, opts)), "Argon2id mismatch: " + id);
                } else {
                    throw new IllegalStateException("Unknown KDF: " + kdf);
                }
            });
        });
    }

    @TestFactory
    Collection<DynamicTest> pqcAndX25519VectorsMatchTypeScript() throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        tests.addAll(iterate("PQC", "key-agreement", vector -> {
            String id = requiredString(vector, "id");
            byte[] sk = HexCodec.decodeStrict(requiredString(vector, "secretKeyHex"), "x25519.sk");
            byte[] peerPk = HexCodec.decodeStrict(requiredString(vector, "peerPublicKeyHex"), "x25519.peerPk");
            return dynamicTest(id, () -> {
                assertHexEquals(expectedString(vector, "publicKeyHex"), HexCodec.encode(X25519.publicFromPrivate(sk)), "X25519 pub mismatch");
                assertHexEquals(expectedString(vector, "sharedSecretHex"), HexCodec.encode(X25519.sharedSecret(sk, peerPk)), "X25519 ss mismatch");
            });
        }));
        tests.addAll(iterate("PQC", "kem", vector -> {
            String id = requiredString(vector, "id");
            MlKemVariant variant = MlKemVariant.valueOf(requiredString(vector, "variant"));
            byte[] keySeed = HexCodec.decodeStrict(requiredString(vector, "keygenSeedHex"), "mlkem.keySeed");
            byte[] encSeed = HexCodec.decodeStrict(requiredString(vector, "encapsulateSeedHex"), "mlkem.encSeed");
            return dynamicTest(id, () -> {
                ByteKeyPair kp = MlKem.keygen(variant, keySeed);
                KemEncapsulation enc = MlKem.encapsulate(variant, kp.publicKey(), encSeed);
                byte[] dec = MlKem.decapsulate(variant, kp.secretKey(), enc.ciphertext());
                assertHexEquals(expectedString(vector, "publicKeySha256Hex"), Sha2.sha256Hex(kp.publicKey()), "ML-KEM pk sha256");
                assertHexEquals(expectedString(vector, "secretKeySha256Hex"), Sha2.sha256Hex(kp.secretKey()), "ML-KEM sk sha256");
                assertHexEquals(expectedString(vector, "ciphertextSha256Hex"), Sha2.sha256Hex(enc.ciphertext()), "ML-KEM ct sha256");
                assertHexEquals(expectedString(vector, "sharedSecretHex"), HexCodec.encode(enc.sharedSecret()), "ML-KEM ss");
                assertArrayEquals(enc.sharedSecret(), dec, "ML-KEM decapsulate");
            });
        }));
        tests.addAll(iterate("PQC", "sign", vector -> {
            String id = requiredString(vector, "id");
            MlDsaVariant variant = MlDsaVariant.valueOf(requiredString(vector, "variant"));
            byte[] keySeed = HexCodec.decodeStrict(requiredString(vector, "keygenSeedHex"), "mldsa.keySeed");
            byte[] ctx = HexCodec.decodeStrict(requiredString(vector, "contextHex"), "mldsa.ctx");
            byte[] msg = requiredString(vector, "input").getBytes(StandardCharsets.UTF_8);
            return dynamicTest(id, () -> {
                ByteKeyPair kp = MlDsa.keygen(variant, keySeed);
                byte[] sig = MlDsa.sign(variant, kp.secretKey(), msg, ctx, true);
                assertHexEquals(expectedString(vector, "publicKeySha256Hex"), Sha2.sha256Hex(kp.publicKey()), "ML-DSA pk sha256");
                assertHexEquals(expectedString(vector, "secretKeySha256Hex"), Sha2.sha256Hex(kp.secretKey()), "ML-DSA sk sha256");
                assertHexEquals(expectedString(vector, "signatureSha256Hex"), Sha2.sha256Hex(sig), "ML-DSA sig sha256");
                assertEquals(true, MlDsa.verify(variant, kp.publicKey(), msg, sig, ctx), "ML-DSA verify");
            });
        }));
        return tests;
    }

    @TestFactory
    Collection<DynamicTest> hybridKemAndSealVectorsMatchTypeScript() throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        tests.addAll(iterate("HYBRID", "kem", vector -> {
            String id = requiredString(vector, "id");
            HybridKemSuite suite = HybridKemSuite.valueOf(requiredString(vector, "suite"));
            byte[] cKeySeed = HexCodec.decodeStrict(requiredString(vector, "classicalKeySeedHex"), "hybrid.cKey");
            byte[] pqKeySeed = HexCodec.decodeStrict(requiredString(vector, "mlKemKeySeedHex"), "hybrid.pqKey");
            byte[] cEncSeed = HexCodec.decodeStrict(requiredString(vector, "classicalEncSeedHex"), "hybrid.cEnc");
            byte[] pqEncSeed = HexCodec.decodeStrict(requiredString(vector, "mlKemEncSeedHex"), "hybrid.pqEnc");
            return dynamicTest(id, () -> {
                ByteKeyPair kp = HybridKem.keygen(suite, cKeySeed, pqKeySeed);
                KemEncapsulation enc = HybridKem.encapsulate(suite, kp.publicKey(), cEncSeed, pqEncSeed);
                byte[] dec = HybridKem.decapsulate(suite, kp.secretKey(), enc.ciphertext());
                assertHexEquals(expectedString(vector, "publicKeySha256Hex"), Sha2.sha256Hex(kp.publicKey()), "Hybrid pk sha256");
                assertHexEquals(expectedString(vector, "ciphertextSha256Hex"), Sha2.sha256Hex(enc.ciphertext()), "Hybrid ct sha256");
                assertHexEquals(expectedString(vector, "sharedSecretHex"), HexCodec.encode(enc.sharedSecret()), "Hybrid ss");
                assertArrayEquals(enc.sharedSecret(), dec, "Hybrid decapsulate");
            });
        }));
        tests.addAll(iterate("HYBRID", "seal-open", vector -> {
            String id = requiredString(vector, "id");
            HybridKemSuite kemSuite = HybridKemSuite.valueOf(requiredString(vector, "kemSuite"));
            byte[] cKeySeed = HexCodec.decodeStrict(requiredString(vector, "classicalKeySeedHex"), "seal.cKey");
            byte[] pqKeySeed = HexCodec.decodeStrict(requiredString(vector, "mlKemKeySeedHex"), "seal.pqKey");
            byte[] aad = HexCodec.decodeStrict(requiredString(vector, "aadHex"), "seal.aad");
            byte[] envelope = HexCodec.decodeStrict(requiredString(vector, "envelopeHex"), "seal.envelope");
            String expectedPlain = expectedString(vector, "plain");
            return dynamicTest(id, () -> {
                ByteKeyPair kp = HybridKem.keygen(kemSuite, cKeySeed, pqKeySeed);
                byte[] opened = HybridSeal.open(kp.secretKey(), envelope, aad);
                assertEquals(expectedPlain, new String(opened, StandardCharsets.UTF_8), "Hybrid GMH1 open mismatch: " + id);
            });
        }));
        return tests;
    }

    private static Collection<DynamicTest> iterate(String algo, String op,
            Function<Map<String, Object>, DynamicTest> mapper) throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        for (Map<String, Object> vector : cases(loadRoot())) {
            if (algo.equals(vector.get("algo")) && op.equals(vector.get("op"))) {
                DynamicTest test = mapper.apply(vector);
                if (test == null) {
                    throw new IllegalStateException("共享向量映射器不得返回 null: " + requiredString(vector, "id"));
                }
                tests.add(test);
            }
        }
        requireTests(algo + "/" + op, tests);
        return tests;
    }

    private static Map<String, Object> loadRoot() throws Exception {
        Map<String, Object> root = loadObject("/vectors/interop.json");
        InteropSchema.validate(root, loadObject("/vectors/interop.schema.json"));
        return root;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> loadObject(String resource) throws Exception {
        Object root = Vectors.load(resource);
        if (!(root instanceof Map)) {
            throw new IllegalStateException("共享向量根节点必须是 JSON object");
        }
        return (Map<String, Object>) root;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> cases(Map<String, Object> root) {
        Object value = root.get("cases");
        if (!(value instanceof List)) {
            throw new IllegalStateException("共享向量 cases 必须是 JSON array");
        }
        List<Map<String, Object>> result = new ArrayList<>();
        for (Object item : (List<?>) value) {
            if (!(item instanceof Map)) {
                throw new IllegalStateException("共享向量 case 必须是 JSON object");
            }
            result.add((Map<String, Object>) item);
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> requiredMap(Map<String, Object> source, String field) {
        Object value = source.get(field);
        if (!(value instanceof Map)) {
            throw new IllegalStateException("共享向量字段必须是 object: " + field);
        }
        return (Map<String, Object>) value;
    }

    private static String requiredAllowEmptyString(Map<String, Object> source, String field) {
        String value = optionalString(source, field);
        if (value == null) {
            throw new IllegalStateException("共享向量缺少字符串字段: " + field);
        }
        return value;
    }

    private static String requiredString(Map<String, Object> source, String field) {
        String value = optionalString(source, field);
        if (value == null || value.isEmpty()) {
            throw new IllegalStateException("共享向量缺少字符串字段: " + field);
        }
        return value;
    }

    private static String optionalString(Map<String, Object> source, String field) {
        Object value = source.get(field);
        if (value == null) {
            return null;
        }
        if (!(value instanceof String)) {
            throw new IllegalStateException("共享向量字段必须是字符串: " + field);
        }
        return (String) value;
    }

    private static int requiredInt(Map<String, Object> source, String field) {
        Object value = source.get(field);
        if (!(value instanceof Number)) {
            throw new IllegalStateException("共享向量字段必须是整数: " + field);
        }
        return ((Number) value).intValue();
    }

    private static String expectedString(Map<String, Object> vector, String field) {
        return requiredString(requiredMap(vector, "expected"), field);
    }

    private static boolean expectedBoolean(Map<String, Object> vector, String field) {
        Object value = requiredMap(vector, "expected").get(field);
        if (!(value instanceof Boolean)) {
            throw new IllegalStateException("共享向量 expected 字段必须是 boolean: " + field);
        }
        return (Boolean) value;
    }

    private static void requireTests(String group, List<DynamicTest> tests) {
        if (tests.isEmpty()) {
            throw new IllegalStateException("共享向量分组没有匹配用例: " + group);
        }
    }

    private static void assertHexEquals(String expected, String actual, String message) {
        assertEquals(expected.toLowerCase(), actual.toLowerCase(), message);
    }

    private static String stringOr(String value, String fallback) {
        return value == null ? fallback : value;
    }
}
