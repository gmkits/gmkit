package cn.gmkit.message;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2KeyPair;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9EncKey;
import cn.gmkit.sm9.SM9EncMasterKey;
import cn.gmkit.sm9.SM9SignKey;
import cn.gmkit.sm9.SM9SignMasterKey;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

import static cn.gmkit.message.Signatures.VerificationResult.*;
import static org.junit.jupiter.api.Assertions.*;

class SignatureMaterialsTest {
    private static final byte[] DATA = {1, 2, 3, -1};
    // Synthetic, opaque SEQUENCE entries. No trust is derived from their contents.
    private static final byte[] CREDENTIALS = Hex.decode("a00a30030201013003020102");
    private static final byte[] REVOCATIONS = Hex.decode("a1053003020103");
    private static final MessageIdentity A = MessageIdentity.sm2(Hex.decode("3000"), BigInteger.ONE);
    private static final MessageIdentity B = MessageIdentity.sm2(Hex.decode("3000"), BigInteger.TEN);

    private static GmMessage attachAndCheck(GmMessage message) {
        assertNull(Signatures.credentials(message));
        assertNull(Signatures.revocations(message));
        byte[] creds = CREDENTIALS.clone();
        byte[] revoked = REVOCATIONS.clone();
        GmMessage enriched = Signatures.withMaterials(message, creds, revoked);
        creds[0] ^= 1;
        revoked[0] ^= 1;
        Signatures.credentials(enriched)[0] ^= 1;
        Signatures.revocations(enriched)[0] ^= 1;
        assertArrayEquals(CREDENTIALS, Signatures.credentials(enriched));
        assertArrayEquals(REVOCATIONS, Signatures.revocations(enriched));
        assertNull(Signatures.credentials(message));
        assertNull(Signatures.revocations(message));

        GmMessage parsed = GmMessage.parse(enriched.encoded());
        List<MessageIdentity> ids = Signatures.signerIdentities(parsed);
        assertThrows(UnsupportedOperationException.class, ids::clear);
        ids.get(0).encoded()[0] ^= 1;
        assertEquals(Signatures.signerIdentities(message), ids);
        assertArrayEquals(message.encoded(), Signatures.withMaterials(parsed, null, null).encoded());
        byte[] replacement = Hex.decode("a0053003020104");
        GmMessage replaced = Signatures.withMaterials(parsed, replacement, null);
        assertArrayEquals(replacement, Signatures.credentials(replaced));
        assertNull(Signatures.revocations(replaced));
        GmMessage onlyRevocations = Signatures.withMaterials(replaced, null, REVOCATIONS);
        assertNull(Signatures.credentials(onlyRevocations));
        assertArrayEquals(REVOCATIONS, Signatures.revocations(onlyRevocations));
        return parsed;
    }

    @Test
    void allExpectedSm2SignaturesMustPassBeforeCallingPolicy() {
        SM2KeyPair a = new SM2().generateKeyPair();
        SM2KeyPair b = new SM2().generateKeyPair();
        Signer first = Signer.sm2(A, a.privateKey(), "A");
        Signer second = Signer.sm2(B, b.privateKey(), "B");
        Verifier alice = Verifier.sm2(A, a.publicKey(), "A");
        Verifier bob = Verifier.sm2(B, b.publicKey(), "B");
        GmMessage signed = attachAndCheck(Signatures.sign(DATA, true, true, first, second));
        assertEquals(new HashSet<>(Arrays.asList(A, B)), new HashSet<>(Signatures.signerIdentities(signed)));
        AtomicInteger calls = new AtomicInteger();
        Predicate<GmMessage> policy = message -> {
            calls.incrementAndGet();
            assertSame(signed, message);
            assertArrayEquals(CREDENTIALS, Signatures.credentials(message));
            assertArrayEquals(REVOCATIONS, Signatures.revocations(message));
            return false;
        };
        assertEquals(INVALID_SIGNATURE, Signatures.verifyWithPolicy(signed, new byte[0], policy, alice, bob));
        assertEquals(INVALID_SIGNATURE, Signatures.verifyWithPolicy(signed, DATA, policy, alice));
        assertEquals(INVALID_SIGNATURE, Signatures.verifyWithPolicy(signed, DATA, policy, alice, alice));
        assertEquals(INVALID_SIGNATURE, Signatures.verifyWithPolicy(signed, DATA, policy,
                alice, Verifier.sm2(B, a.publicKey(), "B")));
        assertEquals(0, calls.get());
        assertTrue(Signatures.verifyAll(signed, DATA, alice, bob));
        assertEquals(UNTRUSTED, Signatures.verifyWithPolicy(signed, DATA, policy, bob, alice));
        assertEquals(1, calls.get());
        assertEquals(TRUSTED, Signatures.verifyWithPolicy(signed, DATA, message -> true, alice, bob));

        GmMessage sealed = attachAndCheck(Envelopes.signAndSealAll(new Signer[]{first, second},
                1, true, DATA, Recipient.sm2(A, a.publicKey())));
        assertArrayEquals(DATA, Envelopes.openSignedAll(sealed, RecipientKey.sm2(A, a.privateKey()), 1, alice, bob));
        assertThrows(IllegalArgumentException.class, () -> Signatures.verifyWithPolicy(sealed, DATA, policy, alice, bob));
        assertEquals(1, calls.get());
    }

    @Test
    void detachedDigestIsScopedToOneMessageAndEverySignerIsChecked() {
        SM2KeyPair a = new SM2().generateKeyPair();
        SM2KeyPair b = new SM2().generateKeyPair();
        Signer first = Signer.sm2(A, a.privateKey(), "A");
        Signer second = Signer.sm2(B, b.privateKey(), "B");
        Verifier alice = Verifier.sm2(A, a.publicKey(), "A");
        Verifier bob = Verifier.sm2(B, b.publicKey(), "B");
        byte[] data = new byte[1024 * 1024];
        GmMessage original = Signatures.sign(data, true, true, first, second);
        assertTrue(Signatures.verifyAll(original, data, bob, alice));
        assertFalse(Signatures.verifyAll(original, data, alice, Verifier.sm2(B, a.publicKey(), "B")));
        data[data.length - 1] = 1;
        GmMessage changed = Signatures.sign(data, true, true, first, second);
        assertFalse(Signatures.verifyAll(original, data, bob, alice));
        assertTrue(Signatures.verifyAll(changed, data, alice, bob));
    }

    @Test
    void importedSm9SigningKeyMustMatchTheActualUser() {
        byte[] alice = {65, 0, -1};
        byte[] bob = {66, 0, -1};
        MessageIdentity a = MessageIdentity.sm9(alice, "20260101000000Z");
        MessageIdentity b = MessageIdentity.sm9(bob, "20260101000000Z");
        String password = "local-test-only";
        try (SM9SignMasterKey master = SM9.generateSignMasterKey();
             SM9SignKey original = master.extractKeyForId(alice)) {
            byte[] pem = original.toEncryptedPem(password);
            try (SM9SignKey unbound = SM9SignKey.fromEncryptedPem(password, pem, null);
                 SM9SignKey labeled = SM9SignKey.fromEncryptedPemForId(password, pem, alice);
                 SM9SignKey mislabeled = SM9SignKey.fromEncryptedPemForId(password, pem, bob)) {
                for (SM9SignKey key : new SM9SignKey[]{original, unbound, labeled}) {
                    GmMessage signed = Signer.sm9(a, key).sign(DATA, false, true);
                    assertTrue(Verifier.sm9(a, master).verify(signed, null));
                    assertThrows(IllegalArgumentException.class, () -> Signer.sm9(b, key));
                }
                assertFalse(mislabeled.matchesIdentity(bob));
                assertTrue(mislabeled.matchesIdentity(alice));
                assertThrows(IllegalArgumentException.class, () -> Signer.sm9(b, mislabeled));
                assertThrows(IllegalArgumentException.class, () -> Signer.sm9(a, mislabeled));
            }
        }
    }

    @Test
    void importedSm9DecryptionKeyMustMatchTheActualUserAndCcmEnvelopeChecksBounds() throws Exception {
        byte[] alice = {65, 0, -1};
        byte[] bob = {66, 0, -1};
        MessageIdentity a = MessageIdentity.sm9(alice, "20260101000000Z");
        MessageIdentity b = MessageIdentity.sm9(bob, "20260101000000Z");
        String password = "local-test-only";
        java.nio.file.Path pemFile = java.nio.file.Files.createTempFile("gmkit-sm9-enc-", ".pem");
        try (SM9EncMasterKey master = SM9.generateEncMasterKey();
             SM9EncKey original = master.extractKeyForId(alice)) {
            byte[] pem = original.toEncryptedPem(password);
            original.exportEncryptedPrivateKeyInfoPem(password, pemFile.toString());
            try (SM9EncKey labeled = SM9EncKey.fromEncryptedPemForId(password, pem, alice);
                 SM9EncKey unlabeledFile = SM9EncKey.importEncryptedPrivateKeyInfoPem(password, pemFile.toString(), null);
                 SM9EncKey mislabeled = SM9EncKey.fromEncryptedPemForId(password, pem, bob)) {
                assertNull(unlabeledFile.getId());
                assertNull(unlabeledFile.getIdBytes());

                GmMessage sealedKem = Envelopes.seal(DATA, Recipient.kem(a, master));
                GmMessage sealedIbe = Envelopes.seal(DATA, Recipient.sm9(a, master));
                assertArrayEquals(DATA, Envelopes.open(sealedKem, RecipientKey.sm9(a, original)));
                assertArrayEquals(DATA, Envelopes.open(sealedKem, RecipientKey.sm9(a, labeled)));
                assertArrayEquals(DATA, Envelopes.open(sealedIbe, RecipientKey.sm9(a, labeled)));
                assertArrayEquals(DATA, Envelopes.open(sealedKem, RecipientKey.sm9(a, unlabeledFile)));
                assertArrayEquals(DATA, Envelopes.open(sealedIbe, RecipientKey.sm9(a, unlabeledFile)));

                assertFalse(mislabeled.matchesIdentity(bob));
                assertTrue(mislabeled.matchesIdentity(alice));
                assertThrows(IllegalArgumentException.class, () -> RecipientKey.sm9(b, original));
                assertThrows(IllegalArgumentException.class, () -> RecipientKey.sm9(b, labeled));
                assertThrows(IllegalArgumentException.class, () -> RecipientKey.sm9(b, unlabeledFile));
                assertThrows(IllegalArgumentException.class, () -> RecipientKey.sm9(b, mislabeled));
                assertThrows(IllegalArgumentException.class, () -> RecipientKey.sm9(a, mislabeled));

                assertThrows(IllegalArgumentException.class, () -> Envelopes.authenticate(
                        cn.gmkit.core.SM4CipherMode.CCM, null, new byte[16 * 1024 * 1024], Recipient.sm9(a, master)));
            }
        } finally {
            java.nio.file.Files.deleteIfExists(pemFile);
        }
    }

    @Test
    void sm9BinaryIdentityAndBothSignedEnvelopeVersionsArePreserved() {
        MessageIdentity id = MessageIdentity.sm9(DATA, "20260507123456Z");
        try (SM9SignMasterKey sig = SM9.generateSignMasterKey();
             SM9SignKey signing = sig.extractKeyForId(DATA);
             SM9EncMasterKey enc = SM9.generateEncMasterKey();
             SM9EncKey decryption = enc.extractKeyForId(DATA)) {
            Signer signer = Signer.sm9(id, signing);
            Verifier verifier = Verifier.sm9(id, sig);
            GmMessage signed = attachAndCheck(signer.sign(DATA, false, false));
            List<MessageIdentity> ids = Signatures.signerIdentities(signed);
            ids.get(0).identityData()[0] ^= 1;
            assertArrayEquals(DATA, ids.get(0).identityData());
            assertEquals(Collections.singletonList(id), ids);
            assertEquals(TRUSTED, Signatures.verifyWithPolicy(signed, null, message -> true, verifier));
            for (int version : new int[]{1, 2}) {
                GmMessage sealed = attachAndCheck(Envelopes.signAndSeal(signer, version, true, DATA, Recipient.kem(id, enc)));
                assertEquals(ids, Signatures.signerIdentities(sealed));
                assertArrayEquals(DATA, Envelopes.openSigned(sealed, RecipientKey.sm9(id, decryption), verifier, version));
            }
        }
    }

    @Test
    void malformedOrMisplacedMaterialsAndUnsignedMessagesAreRejected() {
        SM2KeyPair pair = new SM2().generateKeyPair();
        GmMessage signed = Signer.sm2(A, pair.privateKey(), "A").sign(DATA, false, false);
        for (String invalid : Arrays.asList("a000", "a0023000", "a003020101", "a00731053003020101",
                "a00a30030201023003020101", "a005300302010100", "a08030030201010000", "8000")) {
            byte[] field = Hex.decode(invalid);
            assertThrows(IllegalArgumentException.class, () -> Signatures.withMaterials(signed, field, null), invalid);
            byte[] other = field.clone();
            other[0] |= 1;
            assertThrows(IllegalArgumentException.class, () -> Signatures.withMaterials(signed, null, other), invalid);
        }
        assertThrows(IllegalArgumentException.class, () -> Signatures.withMaterials(signed, REVOCATIONS, null));
        assertThrows(IllegalArgumentException.class, () -> Signatures.withMaterials(signed, null, CREDENTIALS));
        GmMessage data = GmMessage.data(Profile.SM2, DATA);
        assertThrows(IllegalArgumentException.class, () -> Signatures.signerIdentities(data));
        assertThrows(IllegalArgumentException.class, () -> Signatures.credentials(data));
        assertThrows(IllegalArgumentException.class, () -> Signatures.revocations(data));
        assertThrows(IllegalArgumentException.class, () -> Signatures.withMaterials(data, null, null));
    }
}
