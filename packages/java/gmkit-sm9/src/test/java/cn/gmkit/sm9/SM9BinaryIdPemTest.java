package cn.gmkit.sm9;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.*;

class SM9BinaryIdPemTest {
    private static final String PASSWORD = "test-pem-key";
    private static final byte[] ID = {0, -1, -128, 9, 0};
    private static final byte[] OTHER = {0, -1, -127, 9, 0};
    private static final byte[] DATA = {4, 3, 2, 1};

    @Test
    void signingKeyRoundTripsWithoutUtf8Conversion(@TempDir Path dir) {
        Path file = dir.resolve("sign.pem");
        try (SM9SignMasterKey master = SM9.generateSignMasterKey();
             SM9SignKey original = master.extractKeyForId(ID)) {
            assertNull(original.getId());
            assertThrows(SM9Exception.class, () -> original.exportEncryptedPrivateKeyInfoPemForId(
                    PASSWORD, file.toString(), OTHER));
            assertFalse(Files.exists(file));
            original.exportEncryptedPrivateKeyInfoPemForId(PASSWORD, file.toString(), ID);
            byte[] pem = original.toEncryptedPemForId(PASSWORD, ID);
            byte[] supplied = ID.clone();
            try (SM9SignKey memory = SM9SignKey.fromEncryptedPemForId(PASSWORD, pem, supplied);
                 SM9SignKey disk = SM9SignKey.importEncryptedPrivateKeyInfoPemForId(
                         PASSWORD, file.toString(), supplied);
                 SM9SignKey unbound = SM9SignKey.fromEncryptedPem(PASSWORD, pem, null)) {
                supplied[0] ^= 1;
                assertNull(unbound.getIdBytes());
                assertTrue(unbound.matchesIdentity(ID));
                assertFalse(unbound.matchesIdentity(OTHER));
                assertTrue(original.matchesIdentity(ID));
                assertFalse(original.matchesIdentity(OTHER));
                assertThrows(SM9Exception.class, () -> original.matchesIdentity(new byte[0]));
                assertThrows(SM9Exception.class, () -> unbound.toEncryptedPemForId(PASSWORD, ID));
                for (SM9SignKey key : new SM9SignKey[]{memory, disk}) {
                    assertTrue(key.matchesIdentity(ID));
                    assertFalse(key.matchesIdentity(OTHER));
                    assertNull(key.getId());
                    key.getIdBytes()[0] ^= 1;
                    assertArrayEquals(ID, key.getIdBytes());
                    try (SM9Signature verifier = new SM9Signature(false)) {
                        assertTrue(verifier.update(DATA).verifyForId(SM9.sign(key, DATA), master, ID));
                    }
                }
            }
        }
    }

    @Test
    void decryptionKeyRestoresBinaryIdentityForIbeAndKem(@TempDir Path dir) {
        String file = dir.resolve("encrypt.pem").toString();
        try (SM9EncMasterKey master = SM9.generateEncMasterKey();
             SM9EncKey original = master.extractKeyForId(ID);
             Sm9KemEncapsulation kem = SM9.kemEncapsulateForId(master, ID, 16, true)) {
            assertThrows(SM9Exception.class, () -> original.toEncryptedPemForId(PASSWORD, OTHER));
            original.exportEncryptedPrivateKeyInfoPemForId(PASSWORD, file, ID);
            byte[] pem = original.toEncryptedPemForId(PASSWORD, ID);
            assertThrows(SM9Exception.class, () -> SM9EncKey.fromEncryptedPemForId(PASSWORD, pem, new byte[0]));
            byte[] supplied = ID.clone();
            byte[] ct = master.encryptForId(DATA, ID, SM9EncryptOptions.defaults());
            try (SM9EncKey memory = SM9EncKey.fromEncryptedPemForId(PASSWORD, pem, supplied);
                 SM9EncKey disk = SM9EncKey.importEncryptedPrivateKeyInfoPemForId(PASSWORD, file, supplied);
                 SM9EncKey mislabeled = SM9EncKey.fromEncryptedPemForId(PASSWORD, pem, OTHER)) {
                supplied[0] ^= 1;
                assertTrue(original.matchesIdentity(ID));
                assertFalse(original.matchesIdentity(OTHER));
                assertThrows(SM9Exception.class, () -> original.matchesIdentity(new byte[0]));
                assertTrue(mislabeled.matchesIdentity(ID));
                assertFalse(mislabeled.matchesIdentity(OTHER));
                for (SM9EncKey key : new SM9EncKey[]{memory, disk}) {
                    assertTrue(key.matchesIdentity(ID));
                    assertFalse(key.matchesIdentity(OTHER));
                    assertNull(key.getId());
                    key.getIdBytes()[0] ^= 1;
                    assertArrayEquals(ID, key.getIdBytes());
                    assertArrayEquals(DATA, key.decrypt(ct, SM9DecryptOptions.defaults()));
                    assertArrayEquals(kem.keyBytes(), SM9.kemDecapsulate(key, kem.ciphertextBytes(), 16));
                }
            }
        }
    }

    @Test
    void existingStringFactoryRetainsTextAndUtf8() {
        String id = "标识\u0000A";
        try (SM9SignMasterKey sig = SM9.generateSignMasterKey();
             SM9EncMasterKey enc = SM9.generateEncMasterKey();
             SM9SignKey signing = sig.extractKey(id);
             SM9EncKey decrypting = enc.extractKey(id)) {
            assertEquals(id, signing.getId());
            assertEquals(id, decrypting.getId());
            assertArrayEquals(id.getBytes(StandardCharsets.UTF_8), signing.getIdBytes());
            assertArrayEquals(id.getBytes(StandardCharsets.UTF_8), decrypting.getIdBytes());
        }
    }
}
