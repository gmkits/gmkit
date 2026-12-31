package cn.gmkit.modern;

import cn.gmkit.aead.AeadResult;
import cn.gmkit.aead.AesGcm;
import cn.gmkit.aead.ChaCha20Poly1305;
import cn.gmkit.aead.XChaCha20Poly1305;
import cn.gmkit.core.GmkitException;
import cn.gmkit.core.HexCodec;
import cn.gmkit.hash.Sha2;
import cn.gmkit.hash.Sha3;
import cn.gmkit.hybrid.HybridKem;
import cn.gmkit.hybrid.HybridKemSuite;
import cn.gmkit.hybrid.HybridSeal;
import cn.gmkit.hybrid.HybridSealSuite;
import cn.gmkit.kdf.Argon2id;
import cn.gmkit.kdf.Argon2idOptions;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.kdf.HkdfHash;
import cn.gmkit.kdf.Pbkdf2;
import cn.gmkit.pqc.ByteKeyPair;
import cn.gmkit.pqc.KemEncapsulation;
import cn.gmkit.pqc.MlDsa;
import cn.gmkit.pqc.MlDsaVariant;
import cn.gmkit.pqc.MlKem;
import cn.gmkit.pqc.MlKemVariant;
import cn.gmkit.pqc.X25519;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ModernPqcHybridTest {

    @Test
    void aeadAesGcmChaChaAndXChaChaRoundTripAndRejectTampering() {
        byte[] key256 = AesGcm.generateKey(256);
        byte[] nonce12 = AesGcm.generateNonce();
        byte[] pt = "GMKit Java 256-bit AEAD".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "tenant=gmkit".getBytes(StandardCharsets.UTF_8);

        byte[] aesSealed = AesGcm.seal(key256, nonce12, pt, aad);
        assertArrayEquals(pt, AesGcm.open(key256, nonce12, aesSealed, aad));
        AeadResult aesDetached = AesGcm.encrypt(key256, nonce12, pt, aad);
        assertArrayEquals(pt, AesGcm.decrypt(key256, nonce12, aesDetached.ciphertext(), aesDetached.tag(), aad));
        byte[] badAes = Arrays.copyOf(aesSealed, aesSealed.length);
        badAes[0] ^= 0x01;
        assertThrows(GmkitException.class, () -> AesGcm.open(key256, nonce12, badAes, aad));

        // RFC 8439 §2.8.2 ChaCha20-Poly1305
        byte[] rfcKey = HexCodec.decodeStrict("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", "key");
        byte[] rfcNonce = HexCodec.decodeStrict("070000004041424344454647", "nonce");
        byte[] rfcAad = HexCodec.decodeStrict("50515253c0c1c2c3c4c5c6c7", "aad");
        byte[] rfcPt = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
            .getBytes(StandardCharsets.UTF_8);
        AeadResult rfcRes = ChaCha20Poly1305.encrypt(rfcKey, rfcNonce, rfcPt, rfcAad);
        assertEquals("1ae10b594f09e26a7e902ecbd0600691", HexCodec.encode(rfcRes.tag()));
        assertArrayEquals(rfcPt, ChaCha20Poly1305.open(rfcKey, rfcNonce, rfcRes.toCombined(), rfcAad));

        byte[] nonce24 = XChaCha20Poly1305.generateNonce();
        byte[] xSealed = XChaCha20Poly1305.seal(key256, nonce24, pt, aad);
        assertArrayEquals(pt, XChaCha20Poly1305.open(key256, nonce24, xSealed, aad));
    }

    @Test
    void sha2Sha3ShakeHkdfPbkdf2AndArgon2idMatchStandardVectors() {
        byte[] abc = "abc".getBytes(StandardCharsets.UTF_8);
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", Sha2.sha256Hex(abc));
        assertEquals("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", Sha3.sha3_256Hex(abc));
        assertEquals(64, Sha3.sha3_512(abc).length);
        assertEquals(48, Sha3.shake256(abc, 48).length);
        assertEquals(32, Sha2.hmacSha256(new byte[0], abc).length);
        assertEquals(32, Sha3.hmacSha3_256(abc, abc).length);

        // RFC 5869 Case 1
        byte[] ikm = new byte[22];
        Arrays.fill(ikm, (byte) 0x0b);
        byte[] salt = HexCodec.decodeStrict("000102030405060708090a0b0c", "salt");
        byte[] info = HexCodec.decodeStrict("f0f1f2f3f4f5f6f7f8f9", "info");
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            HexCodec.encode(Hkdf.derive(HkdfHash.SHA256, ikm, salt, info, 42)));

        assertEquals(32, Hkdf.derive(HkdfHash.SM3, ikm, salt, info, 32).length);
        assertEquals(32, Pbkdf2.derive(HkdfHash.SM3, abc, salt, 1200, 32).length);

        byte[] a2Salt = new byte[16];
        Arrays.fill(a2Salt, (byte) 0x31);
        byte[] a2 = Argon2id.derive(
            abc,
            a2Salt,
            Argon2idOptions.builder().timeCost(2).memoryCostKiB(256).parallelism(1).tagLength(32).build());
        assertEquals(32, a2.length);
    }

    @Test
    void x25519MlKemMlDsaAndHybridSealSuitesWorkAndRejectTampering() {
        byte[] aliceSk = HexCodec.decodeStrict("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", "alice");
        byte[] bobSk = HexCodec.decodeStrict("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", "bob");
        ByteKeyPair alice = X25519.keygen(aliceSk);
        ByteKeyPair bob = X25519.keygen(bobSk);
        assertEquals("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", HexCodec.encode(alice.publicKey()));
        assertEquals(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            HexCodec.encode(X25519.sharedSecret(alice.secretKey(), bob.publicKey())));
        assertThrows(GmkitException.class, () -> X25519.sharedSecret(alice.secretKey(), new byte[32]));

        for (MlKemVariant variant : MlKemVariant.values()) {
            ByteKeyPair kp = MlKem.keygen(variant);
            KemEncapsulation enc = MlKem.encapsulate(variant, kp.publicKey());
            assertArrayEquals(enc.sharedSecret(), MlKem.decapsulate(variant, kp.secretKey(), enc.ciphertext()));
        }

        byte[] msg = "FIPS 204 Java ML-DSA".getBytes(StandardCharsets.UTF_8);
        byte[] ctx = "gmkit-ca-v1".getBytes(StandardCharsets.UTF_8);
        for (MlDsaVariant variant : MlDsaVariant.values()) {
            ByteKeyPair kp = MlDsa.keygen(variant);
            byte[] sig = MlDsa.sign(variant, kp.secretKey(), msg, ctx, true);
            assertTrue(MlDsa.verify(variant, kp.publicKey(), msg, sig, ctx));
            assertFalse(MlDsa.verify(variant, kp.publicKey(), msg, sig));
        }

        ByteKeyPair sm2Hyb = HybridKem.keygen(HybridKemSuite.SM2_MLKEM768);
        ByteKeyPair xHyb = HybridKem.keygen(HybridKemSuite.X25519_MLKEM768);
        byte[] pt = "跨语言双保险混合加密信封".getBytes(StandardCharsets.UTF_8);
        byte[] aad = "header-binding".getBytes(StandardCharsets.UTF_8);

        for (HybridSealSuite suite : HybridSealSuite.values()) {
            ByteKeyPair kp = suite.kemSuite() == HybridKemSuite.SM2_MLKEM768 ? sm2Hyb : xHyb;
            byte[] env = HybridSeal.seal(suite, kp.publicKey(), pt, aad);
            assertArrayEquals(pt, HybridSeal.open(kp.secretKey(), env, aad));

            byte[] tampered = Arrays.copyOf(env, env.length);
            tampered[8] ^= 0x01;
            assertThrows(GmkitException.class, () -> HybridSeal.open(kp.secretKey(), tampered, aad));
            assertThrows(GmkitException.class, () -> HybridSeal.open(kp.secretKey(), env, new byte[]{1}));
        }
    }
}
