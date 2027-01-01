package cn.gmkit.sm9;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SM9V2Test {
    private static final byte[] MSG = "密钥封装与密钥交换".getBytes(StandardCharsets.UTF_8);
    private static final byte[] EMPTY = new byte[0];

    @Test
    void memoryPemAndCompressedSignature() {
        assertEquals(2, SM9.capabilityLevel(), SM9.nativeLoadErrorMessage());
        String pass = "口令-👋";
        try (SM9SignMasterKey original = SM9.generateSignMasterKey();
             SM9SignMasterKey master = SM9SignMasterKey.fromEncryptedPem(pass, original.toEncryptedPem(pass));
             SM9SignMasterKey pub = SM9SignMasterKey.fromPublicPem(master.toPublicPem(true));
             SM9SignKey sign = master.extractKey("Alice");
             SM9SignKey copy = SM9SignKey.fromEncryptedPem(pass, sign.toEncryptedPem(pass), "Alice")) {
            byte[] der = SM9.sign(copy, MSG, true);
            assertEquals(72, der.length);
            assertTrue(SM9.verify(pub, "Alice", MSG, der));
            assertFalse(SM9.verify(pub, "Bob", MSG, der));
            assertThrows(SM9Exception.class, () -> pub.toEncryptedPem(pass));
            byte[] pem = sign.toEncryptedPem(pass);
            assertThrows(SM9Exception.class, () -> SM9SignKey.fromEncryptedPem("wrong", pem, "Alice"));
        }
        try (SM9EncMasterKey original = SM9.generateEncMasterKey();
             SM9EncMasterKey master = SM9EncMasterKey.fromEncryptedPem(pass, original.toEncryptedPem(pass));
             SM9EncMasterKey pub = SM9EncMasterKey.fromPublicPem(master.toPublicPem(true));
             SM9EncKey user = master.extractKey("Bob");
             SM9EncKey copy = SM9EncKey.fromEncryptedPem(pass, user.toEncryptedPem(pass), "Bob")) {
            assertArrayEquals(MSG, copy.decrypt(pub.encrypt(MSG, "Bob")));
            assertThrows(SM9Exception.class, () -> pub.extractKey("Alice"));
        }
    }

    @Test
    void streamingSignatureUsesRequestedPointFormatAndAllowsAnUnlabelledKey() {
        try (SM9SignMasterKey master = SM9.generateSignMasterKey();
             SM9SignKey user = master.extractKey("Alice");
             SM9SignKey copy = SM9SignKey.fromEncryptedPem("pass", user.toEncryptedPem("pass"), null);
             SM9Signature signer = new SM9Signature(true)) {
            assertNull(copy.getId());
            for (boolean compressed : new boolean[]{true, false}) {
                signer.update(MSG, 0, 2).update(MSG, 2, MSG.length - 2);
                assertThrows(SM9Exception.class, () -> signer.sign(null, compressed));
                byte[] signature = signer.sign(copy, compressed);
                assertEquals(compressed ? 72 : 104, signature.length);
                assertTrue(SM9.verify(master, "Alice", MSG, signature));
                assertThrows(SM9Exception.class, () -> signer.sign(copy, compressed));
                signer.reset(true);
            }
            assertThrows(SM9Exception.class, () -> SM9SignKey.fromEncryptedPem("pass", user.toEncryptedPem("pass"), " "));
        }
    }

    @Test
    void kemSeparatesWireBytesAndLocalArchive() {
        try (SM9EncMasterKey master = SM9.generateEncMasterKey(); SM9EncKey bob = master.extractKey("Bob")) {
            for (boolean compressed : new boolean[]{false, true}) {
                Sm9KemEncapsulation result = compressed ? SM9.kemEncapsulate(master, "Bob", 32, true)
                    : SM9.kemEncapsulate(master, "Bob", 32);
                try (Sm9KemEncapsulation local = SM9KeyPackage.decode(SM9KeyPackage.encode(result))) {
                    byte[] raw = result.ciphertextBytes();
                    byte[] blob = result.ciphertextDer();
                    byte[] archive = SM9KeyPackage.encode(local);
                    assertEquals(compressed ? 33 : 65, raw.length);
                    assertEquals(compressed ? 36 : 68, blob.length);
                    assertEquals(compressed ? 72 : 104, archive.length);
                    assertArrayEquals(raw, SM9KeyPackage.fromDer(blob));
                    assertArrayEquals(blob, SM9KeyPackage.toDer(raw));
                    assertArrayEquals(local.keyBytes(), SM9.kemDecapsulate(bob, raw, 32));
                    assertThrows(SM9Exception.class, () -> SM9.kemDecapsulate(bob, blob, 32));
                    assertThrows(SM9Exception.class, () -> SM9.kemDecapsulate(bob, archive, 32));
                    raw[0] = 0;
                    blob[2] = 1;
                    assertThrows(SM9Exception.class, () -> SM9KeyPackage.fromDer(blob));
                    assertThrows(SM9Exception.class, () -> SM9KeyPackage.decode(Arrays.copyOf(archive, archive.length + 1)));
                    assertArrayEquals(result.ciphertextBytes(), local.ciphertextBytes());
                    Arrays.fill(result.keyBytes(), (byte) 0);
                    assertArrayEquals(result.keyBytes(), local.keyBytes());
                } finally {
                    result.close();
                    result.close();
                }
                assertThrows(SM9Exception.class, result::keyBytes);
            }
            for (int length : new int[]{0, 1025, Integer.MAX_VALUE}) {
                assertThrows(SM9Exception.class, () -> SM9.kemEncapsulate(master, "Bob", length));
                assertThrows(SM9Exception.class, () -> SM9.keyExchange(bob, "Alice", false, length, true, false));
            }
        }
    }

    @Test
    void authenticatedIbeRequiresTheSelectedProfile() {
        try (SM9EncMasterKey master = SM9.generateEncMasterKey(); SM9EncKey bob = master.extractKey("Bob")) {
            byte[] legacy = SM9.encrypt(master, "Bob", MSG);
            assertThrows(SM9Exception.class, () -> bob.decrypt(legacy, SM9DecryptOptions.defaults()));
            assertArrayEquals(MSG, bob.decrypt(legacy, new SM9DecryptOptions(Sm9CipherScheme.KDF_STREAM_XOR,
                Sm9DecryptMacPolicy.DUAL_READ_COMPAT)));
            assertArrayEquals(MSG, bob.decrypt(master.encrypt(MSG, "Bob", SM9EncryptOptions.defaults())));
            for (Sm9CipherScheme mode : Sm9CipherScheme.values()) {
                SM9EncryptOptions enc = new SM9EncryptOptions(mode, Sm9MacMode.STANDARD_SM3, true);
                SM9DecryptOptions dec = new SM9DecryptOptions(mode, Sm9DecryptMacPolicy.STRICT_STANDARD_SM3);
                byte[] ct = SM9.encrypt(master, "Bob", new byte[256], enc);
                assertArrayEquals(new byte[256], SM9.decrypt(bob, ct, dec));
                assertThrows(SM9Exception.class, () -> bob.decrypt(ct));
                if (mode != Sm9CipherScheme.KDF_STREAM_XOR) {
                    assertThrows(SM9Exception.class, () -> new SM9EncryptOptions(mode, Sm9MacMode.GMSSL_LEGACY_HMAC, false));
                    assertThrows(SM9Exception.class, () -> new SM9DecryptOptions(mode, Sm9DecryptMacPolicy.DUAL_READ_COMPAT));
                    assertThrows(SM9Exception.class, () -> bob.decrypt(ct, SM9DecryptOptions.defaults()));
                }
                ct[ct.length - 1] ^= 1;
                assertThrows(SM9Exception.class, () -> bob.decrypt(ct, dec));
            }
        }
    }

    @Test
    void confirmedExchangeWithholdsKeyUntilTheCorrectStep() {
        try (SM9EncMasterKey master = SM9.generateEncMasterKey();
             SM9EncKey alice = master.extractKey("Alice"); SM9EncKey bob = master.extractKey("Bob")) {
            for (int tamper : new int[]{0, 1, 2}) {
                try (SM9KeyExchange a = SM9.keyExchange(alice, "Bob", true, 32, true, true);
                     SM9KeyExchange b = SM9.keyExchange(bob, "Alice", false, 32, true, false)) {
                    byte[] ra = a.publicPoint(), rb = b.publicPoint();
                    byte[] s1 = b.receive(ra, EMPTY);
                    assertThrows(SM9Exception.class, a::keyBytes);
                    assertThrows(SM9Exception.class, b::keyBytes);
                    if (tamper == 1) {
                        s1[0] ^= 1;
                        assertThrows(SM9Exception.class, () -> a.receive(rb, s1));
                        assertThrows(SM9Exception.class, a::keyBytes);
                        assertThrows(SM9Exception.class, a::publicPoint);
                        continue;
                    }
                    byte[] s2 = a.receive(rb, s1);
                    assertThrows(SM9Exception.class, b::keyBytes);
                    if (tamper == 2) {
                        s2[0] ^= 1;
                        assertThrows(SM9Exception.class, () -> b.confirm(s2));
                        assertThrows(SM9Exception.class, b::keyBytes);
                    } else {
                        b.confirm(s2);
                        assertArrayEquals(a.keyBytes(), b.keyBytes());
                    }
                }
            }
        }
    }

    @Test
    void keyPackageValidatesCurveMembershipAndExchangeReusesCachedPairing() {
        try (SM9EncMasterKey master = SM9.generateEncMasterKey();
             SM9EncKey aliceExtracted = master.extractKey("Alice");
             SM9EncKey bobExtracted = master.extractKey("Bob");
             SM9EncKey aliceReloaded = SM9EncKey.fromEncryptedPem("pass", aliceExtracted.toEncryptedPem("pass"), "Alice");
             SM9EncKey bobReloaded = SM9EncKey.fromEncryptedPem("pass", bobExtracted.toEncryptedPem("pass"), "Bob")) {
            try (Sm9KemEncapsulation uncompressed = SM9.kemEncapsulate(master, "Bob", 32, false)) {
                byte[] offCurveUncompressed = uncompressed.ciphertextBytes();
                offCurveUncompressed[offCurveUncompressed.length - 1] ^= 1;
                assertThrows(SM9Exception.class, () -> SM9KeyPackage.toDer(offCurveUncompressed));
                byte[] badDer = uncompressed.ciphertextDer();
                badDer[badDer.length - 1] ^= 1;
                assertThrows(SM9Exception.class, () -> SM9KeyPackage.fromDer(badDer));
                byte[] badArchive = SM9KeyPackage.encode(uncompressed);
                badArchive[badArchive.length - 1] ^= 1;
                assertThrows(SM9Exception.class, () -> SM9KeyPackage.decode(badArchive));
            }
            byte[] outOfFieldCompressed = new byte[33];
            Arrays.fill(outOfFieldCompressed, (byte) 0xFF);
            outOfFieldCompressed[0] = 0x02;
            assertThrows(SM9Exception.class, () -> SM9KeyPackage.toDer(outOfFieldCompressed));

            byte[] nonResidueCompressed = new byte[33];
            nonResidueCompressed[0] = 0x02;
            nonResidueCompressed[32] = 0x01; // x = 1 => x^3 + 5 = 6, non-residue over SM9 Fp
            assertThrows(SM9Exception.class, () -> SM9KeyPackage.toDer(nonResidueCompressed));

            for (SM9EncKey[] pair : new SM9EncKey[][]{
                    {aliceExtracted, bobExtracted},
                    {aliceReloaded, bobReloaded},
                    {aliceReloaded, bobReloaded}}) {
                try (SM9KeyExchange a = SM9.keyExchange(pair[0], "Bob", true, 32, false, true);
                     SM9KeyExchange b = SM9.keyExchange(pair[1], "Alice", false, 32, false, true)) {
                    byte[] ra = a.publicPoint();
                    byte[] rb = b.publicPoint();
                    assertEquals(0, b.receive(ra, EMPTY).length);
                    assertEquals(0, a.receive(rb, EMPTY).length);
                    assertArrayEquals(a.keyBytes(), b.keyBytes());
                }
            }
        }
    }
}
