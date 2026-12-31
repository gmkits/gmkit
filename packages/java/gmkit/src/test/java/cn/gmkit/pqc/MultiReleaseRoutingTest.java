package cn.gmkit.pqc;

import cn.gmkit.aead.ChaCha20Poly1305;
import cn.gmkit.core.GmkitException;
import cn.gmkit.hash.Sha3;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.kdf.HkdfHash;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 覆盖目标算法在所有边界条件（含空密钥 HMAC-SHA3、RFC 7748 高位掩码、损坏展开私钥拒绝、ML-KEM/ML-DSA 与 HKDF）下的一致性。
 * <p>
 * 说明：Maven Surefire 在 {@code test} 阶段运行于未打包目录（{@code target/classes}），测试 Java 8 基线层；
 * 当以打包后的 Multi-Release JAR 运行并传入 {@code -Dgmkit.test.expectPackagedMr=true}（如 Failsafe / 发布消费门禁）时，
 * 同时断言对应 JDK 版本的 {@code META-INF/versions/{11,21,25}} JCA 桥接层已被 JVM 类加载器真实激活。
 */
class MultiReleaseRoutingTest {

    @Test
    void packagedMultiReleaseJarShouldActivateExpectedJcaTiers() throws Exception {
        if (!Boolean.getBoolean("gmkit.test.expectPackagedMr")) {
            return;
        }
        int feature = currentFeatureVersion();
        assertEquals(feature >= 11 ? "JCA-JDK11" : "BC-JDK8", probeTier("cn.gmkit.aead.ChaCha20JcaBridge"));
        assertEquals(
            feature >= 25 ? "JCA-JDK25" : (feature >= 21 ? "JCA-JDK21" : "BC-JDK8"),
            probeTier("cn.gmkit.hash.Sha3JcaBridge"));
        assertEquals(feature >= 25 ? "JCA-JDK25" : "BC-JDK8", probeTier("cn.gmkit.kdf.HkdfJcaBridge"));
        assertEquals(feature >= 25 ? "JCA-JDK25" : "BC-JDK8", probeTier("cn.gmkit.pqc.PqcJcaBridge"));
    }

    @Test
    void sha3AndEmptyKeyHmacSha3ShouldMatchAcrossRuntimes() {
        byte[] msg = "gmkit-mrjar-sha3".getBytes(StandardCharsets.UTF_8);
        assertEquals(32, Sha3.sha3_256(msg).length);
        assertEquals(48, Sha3.sha3_384(msg).length);
        assertEquals(64, Sha3.sha3_512(msg).length);
        assertEquals(32, Sha3.sha3_256(new byte[0]).length);

        // 空密钥 HMAC-SHA3 与单零字节密钥在 RFC 2104 下必须逐字节一致
        assertArrayEquals(Sha3.hmacSha3_256(new byte[1], msg), Sha3.hmacSha3_256(new byte[0], msg));
        assertArrayEquals(Sha3.hmacSha3_384(new byte[1], msg), Sha3.hmacSha3_384(new byte[0], msg));
        assertArrayEquals(Sha3.hmacSha3_512(new byte[1], msg), Sha3.hmacSha3_512(new byte[0], msg));
    }

    @Test
    void chaCha20AndX25519MsbMaskingShouldRoundTrip() {
        byte[] key = ChaCha20Poly1305.generateKey();
        byte[] nonce = ChaCha20Poly1305.generateNonce();
        byte[] plain = "gmkit-mrjar-chacha20".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "hdr-v1".getBytes(StandardCharsets.UTF_8);
        byte[] sealed = ChaCha20Poly1305.seal(key, nonce, plain, aad);
        assertArrayEquals(plain, ChaCha20Poly1305.open(key, nonce, sealed, aad));
        assertArrayEquals(new byte[0], ChaCha20Poly1305.open(key, nonce, ChaCha20Poly1305.seal(key, nonce, new byte[0])));

        ByteKeyPair alice = X25519.keygen();
        ByteKeyPair bob = X25519.keygen();
        byte[] bobMsbSet = bob.publicKey().clone();
        bobMsbSet[31] |= (byte) 0x80;
        byte[] bobMsbCleared = bob.publicKey().clone();
        bobMsbCleared[31] &= 0x7f;
        assertArrayEquals(
            X25519.sharedSecret(alice.secretKey(), bobMsbCleared),
            X25519.sharedSecret(alice.secretKey(), bobMsbSet));
    }

    @Test
    void hkdfMlKemAndMlDsaShouldRoundTripAndRejectCorruptedKeys() {
        byte[] ikm = "gmkit-hkdf-ikm-material".getBytes(StandardCharsets.UTF_8);
        byte[] salt = "gmkit-salt".getBytes(StandardCharsets.UTF_8);
        byte[] info = "gmkit-info".getBytes(StandardCharsets.UTF_8);
        for (HkdfHash hash : HkdfHash.values()) {
            byte[] prk = Hkdf.extract(hash, ikm, salt);
            byte[] expanded = Hkdf.expand(hash, prk, info, 48);
            assertArrayEquals(expanded, Hkdf.derive(hash, ikm, salt, info, 48));
        }
        // 空 IKM 边界回退检查
        assertEquals(32, Hkdf.derive(HkdfHash.SHA256, new byte[0], null, null, 32).length);

        for (MlKemVariant variant : MlKemVariant.values()) {
            ByteKeyPair kp = MlKem.keygen(variant);
            KemEncapsulation enc = MlKem.encapsulate(variant, kp.publicKey());
            assertArrayEquals(enc.sharedSecret(), MlKem.decapsulate(variant, kp.secretKey(), enc.ciphertext()));

            byte[] badPub = new byte[variant.publicKeyLength()];
            Arrays.fill(badPub, (byte) 0xff);
            assertThrows(GmkitException.class, () -> MlKem.encapsulate(variant, badPub));

            byte[] badSk = kp.secretKey().clone();
            badSk[badSk.length - 40] ^= 0x01; // 破坏 FIPS 203 §7.3 h = SHA3-256(ek)
            assertThrows(GmkitException.class, () -> MlKem.decapsulate(variant, badSk, enc.ciphertext()));
        }

        byte[] msg = "gmkit-mrjar-mldsa".getBytes(StandardCharsets.UTF_8);
        byte[] ctx = "domain-ctx".getBytes(StandardCharsets.UTF_8);
        for (MlDsaVariant variant : MlDsaVariant.values()) {
            ByteKeyPair kp = MlDsa.keygen(variant);
            byte[] sigNoCtx = MlDsa.sign(variant, kp.secretKey(), msg);
            assertTrue(MlDsa.verify(variant, kp.publicKey(), msg, sigNoCtx));
            assertFalse(MlDsa.verify(variant, kp.publicKey(), msg, sigNoCtx, ctx));

            byte[] sigWithCtx = MlDsa.sign(variant, kp.secretKey(), msg, ctx, true);
            assertTrue(MlDsa.verify(variant, kp.publicKey(), msg, sigWithCtx, ctx));

            // 损坏展开私钥（rho、tr、s1/s2 非法系数）在 BC 与 JDK 25 JCA 路径均必须一致抛出 GmkitException
            byte[] badRho = kp.secretKey().clone();
            badRho[0] ^= 0x01;
            assertThrows(GmkitException.class, () -> MlDsa.sign(variant, badRho, msg));

            byte[] badTr = kp.secretKey().clone();
            badTr[70] ^= 0x01;
            assertThrows(GmkitException.class, () -> MlDsa.sign(variant, badTr, msg));

            byte[] badS1 = kp.secretKey().clone();
            badS1[130] = (byte) 0xff;
            assertThrows(GmkitException.class, () -> MlDsa.sign(variant, badS1, msg));

            byte[] badS2 = kp.secretKey().clone();
            badS2[900] = (byte) 0xff;
            assertThrows(GmkitException.class, () -> MlDsa.sign(variant, badS2, msg));
        }
    }

    private static String probeTier(String fqcn) throws Exception {
        Class<?> cls = Class.forName(fqcn);
        Method m = cls.getDeclaredMethod("activeBackend");
        m.setAccessible(true);
        return (String) m.invoke(null);
    }

    private static int currentFeatureVersion() {
        String spec = System.getProperty("java.specification.version", "1.8");
        if (spec.startsWith("1.")) {
            spec = spec.substring(2);
        }
        int dot = spec.indexOf('.');
        if (dot > 0) {
            spec = spec.substring(0, dot);
        }
        return Integer.parseInt(spec);
    }
}
