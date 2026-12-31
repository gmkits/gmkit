package cn.gmkit.pqc;

import cn.gmkit.aead.ChaCha20Poly1305;
import cn.gmkit.hash.Sha3;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.kdf.HkdfHash;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 覆盖 Multi-Release JCA 路由目标算法在所有边界条件（含空密钥 HMAC-SHA3、RFC 7748 高位掩码、ML-KEM/ML-DSA 与 HKDF）下的一致性。
 */
class MultiReleaseRoutingTest {

    @Test
    void sha3AndEmptyKeyHmacSha3ShouldMatchAcrossRuntimes() {
        byte[] msg = "gmkit-mrjar-sha3".getBytes(StandardCharsets.UTF_8);
        assertEquals(32, Sha3.sha3_256(msg).length);
        assertEquals(48, Sha3.sha3_384(msg).length);
        assertEquals(64, Sha3.sha3_512(msg).length);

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
    void hkdfMlKemAndMlDsaShouldRoundTripAcrossAllVariants() {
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
        }
    }
}
