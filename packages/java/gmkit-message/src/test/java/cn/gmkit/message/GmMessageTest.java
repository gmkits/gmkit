package cn.gmkit.message;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;

import cn.gmkit.core.SM2SignatureInputFormat;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2KeyPair;
import cn.gmkit.sm2.SM2VerifyOptions;
import cn.gmkit.sm9.SM9;
import cn.gmkit.sm9.SM9EncKey;
import cn.gmkit.sm9.SM9EncMasterKey;
import cn.gmkit.sm9.SM9KeyExchange;
import cn.gmkit.sm9.SM9SignKey;
import cn.gmkit.sm9.SM9SignMasterKey;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

import static cn.gmkit.message.Der.*;
import static org.junit.jupiter.api.Assertions.*;

class GmMessageTest {
    private static final byte[] MESSAGE = {0, 3, 4, -1, 5, 6};
    private static final byte[] BINARY_ID = {0, -1, -128, 97};
    private static final String TIME = "20260507123456Z";
    private static final Path VECTORS = Paths.get("../../../vectors/messages");
    private static final MessageIdentity A = MessageIdentity.sm2(new byte[]{48, 0}, BigInteger.ONE);
    private static final MessageIdentity B = MessageIdentity.sm2(new byte[]{48, 0}, BigInteger.TEN);
    private static final MessageIdentity ALICE = MessageIdentity.sm9(BINARY_ID, TIME);
    private static final MessageIdentity BOB = MessageIdentity.sm9(MESSAGE, TIME);

    private static byte[] fixture(String name) throws Exception {
        return Files.readAllBytes(VECTORS.resolve(name));
    }

    @Test
    void detachedDigestExample() {
        // #region java-message-example
        // 1. 准备原文和分离摘要
        byte[] content = "GMKit".getBytes(StandardCharsets.UTF_8);
        byte[] wire = GmMessage.digested(Profile.SM2, content, true).encoded();

        // 2. 解析消息并验证原文的成功断言。核对摘要无法替代验签。
        GmMessage message = GmMessage.parse(wire);
        assertTrue(message.verifyDigest(content));

        // 3. 篡改原文后验证失败断言
        content[0] ^= 1;
        assertFalse(message.verifyDigest(content));
        // #endregion java-message-example
    }

    @Test
    void registryMatchesSharedDerValues() throws Exception {
        List<String> rows = Files.readAllLines(VECTORS.resolve("oid.csv"), StandardCharsets.UTF_8);
        Set<String> found = new HashSet<>();
        for (String line : rows.subList(1, rows.size())) {
            String[] row = line.split(",");
            String name = row[1].toUpperCase(Locale.ROOT);
            if (row[0].startsWith("33560")) {
                assertEquals(row[2], GmOids.class.getField(name).get(null));
            } else {
                Profile p = row[0].startsWith("35275") ? Profile.SM2 : Profile.SM9;
                assertEquals(name, MessageType.resolve(p, row[2]).name().replace("_", ""));
            }
            assertTrue(found.add(row[2]));
            assertEquals(row[3], Hex.toHexString(encode(oid(row[2]))));
        }
        assertEquals(48, found.size());
    }

    @Test
    void publicExamplesAreCheckedIndependently() throws Exception {
        SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(fixture("sm2-a1-spki.der"));
        String publicKey = Hex.toHexString(spki.getPublicKeyData().getOctets());
        SM2VerifyOptions options = SM2VerifyOptions.builder().signatureFormat(SM2SignatureInputFormat.DER)
                .userId(SM2.DEFAULT_USER_ID).build();
        assertTrue(new SM2().verify(publicKey, fixture("sm2-a1-message.bin"), fixture("sm2-a1-sig.der"), options));
        for (String f : new String[]{"sm2-a2.der", "sm2-a4.der"}) {
            byte[] encoded = fixture(f);
            GmMessage m = GmMessage.parse(encoded);
            assertArrayEquals(encoded, m.encoded());
            assertEquals(GmOids.SM4_CBC, EncryptedContentInfo.from(m).algorithm());
        }
        try (SM9SignMasterKey master = SM9SignMasterKey.fromPublicPem(fixture("sm9-b1-public.pem"))) {
            assertTrue(SM9.verify(master, "alice@example.com", "Hello World!".getBytes(StandardCharsets.US_ASCII),
                    fixture("sm9-b1-sig.der")));
        }
        byte[] encoded = fixture("sm9-b6.der");
        assertArrayEquals(encoded, GmMessage.digested(Profile.SM9, new byte[]{97, 98, 99}, false).encoded());
        assertTrue(GmMessage.parse(encoded).verifyDigest(null));
    }

    @Test
    void attachedAndDetachedAreDistinctAndImmutable() {
        for (Profile p : Profile.values()) {
            byte[] data = MESSAGE.clone();
            GmMessage message = GmMessage.data(p, data);
            data[0] ^= 1;
            message.content()[0] ^= 1;
            assertArrayEquals(MESSAGE, message.content());
            GmMessage attached = GmMessage.digested(p, new byte[0], false);
            assertTrue(attached.verifyDigest(null));
            assertThrows(IllegalArgumentException.class, () -> attached.verifyDigest(new byte[0]));
            GmMessage external = GmMessage.digested(p, MESSAGE, true);
            assertNull(external.content());
            assertThrows(IllegalArgumentException.class, () -> external.verifyDigest(null));
            assertTrue(external.verifyDigest(MESSAGE));
            assertFalse(external.verifyDigest(data));
            byte[] key = new byte[16];
            GmMessage symmetric = Envelopes.encrypt(p, key, MESSAGE);
            assertArrayEquals(MESSAGE, Envelopes.decrypt(symmetric, key));
            ASN1Sequence info = ASN1Sequence.getInstance(symmetric.fields().getObjectAt(1));
            assertTrue(tagged(info.getObjectAt(2), p == Profile.SM2 ? 0 : 2));
        }
    }

    @Test
    void encryptedDataPreservesUnsupportedFieldsForInspectionOnly() {
        byte[] key = new byte[16];
        for (Profile profile : Profile.values()) {
            GmMessage symmetric = Envelopes.encrypt(profile, key, MESSAGE);
            assertAttachedDataOnly(symmetric, m -> Envelopes.decrypt(m, key));
        }
        try (SM9EncMasterKey enc = SM9.generateEncMasterKey();
             SM9EncKey bob = enc.extractKeyForId(MESSAGE)) {
            GmMessage direct = Envelopes.encryptSm9(enc, BOB, MESSAGE);
            assertAttachedDataOnly(direct, m -> Envelopes.decryptSm9(m, bob));
        }
    }

    private static void assertAttachedDataOnly(GmMessage message, Consumer<GmMessage> decrypt) {
        Profile p = message.profile();
        ASN1Sequence info = ASN1Sequence.getInstance(message.fields().getObjectAt(1));
        GmMessage detached = GmMessage.wrap(p, MessageType.ENCRYPTED_DATA,
                seq(integer(2), seq(info.getObjectAt(0), info.getObjectAt(1))));
        assertNull(EncryptedContentInfo.from(detached).ciphertext());
        assertThrows(IllegalArgumentException.class, () -> decrypt.accept(detached));

        GmMessage nested = GmMessage.wrap(p, MessageType.ENCRYPTED_DATA, seq(integer(2),
                seq(oid(p.oid(MessageType.DIGESTED_DATA)), info.getObjectAt(1), info.getObjectAt(2))));
        assertEquals(MessageType.DIGESTED_DATA, EncryptedContentInfo.from(nested).type());
        assertThrows(IllegalArgumentException.class, () -> decrypt.accept(nested));

        // An empty shared field is still present. SM9 places it before the ciphertext.
        for (int i = 0; i < 2; i++) {
            byte[] value = i == 0 ? BINARY_ID : new byte[0];
            ASN1Sequence shared = p == Profile.SM2
                    ? seq(info.getObjectAt(0), info.getObjectAt(1), info.getObjectAt(2), implicit(i + 1, octets(value)))
                    : seq(info.getObjectAt(0), info.getObjectAt(1), implicit(i, octets(value)), info.getObjectAt(2));
            GmMessage tagged = GmMessage.wrap(p, MessageType.ENCRYPTED_DATA, seq(integer(2), shared));
            EncryptedContentInfo parsed = EncryptedContentInfo.from(tagged);
            assertArrayEquals(value, i == 0 ? parsed.sharedInfo1() : parsed.sharedInfo2());
            assertThrows(IllegalArgumentException.class, () -> decrypt.accept(tagged));
        }
    }

    @Test
    void sm9IbeC2LimitAppliesBeforeDecryption() {
        try (SM9EncMasterKey enc = SM9.generateEncMasterKey()) {
            GmMessage direct = Envelopes.encryptSm9(enc, BOB, MESSAGE);
            ASN1Sequence cipher = ASN1Sequence.getInstance(read(EncryptedContentInfo.from(direct).ciphertext()));
            int limit = SM9.MAX_SINGLE_IBE_PLAINTEXT_BYTES;
            // Exercise the wire validator without encrypting or re-encoding a 16 MiB message.
            Recipient.validateIbe(withC2(cipher, limit), false);
            assertThrows(IllegalArgumentException.class, () -> Recipient.validateIbe(withC2(cipher, limit + 1), false));
            assertThrows(IllegalArgumentException.class, () -> Recipient.validateIbe(withC2(cipher, 0), false));
            Recipient.validateIbe(withC2(cipher, 16), true);
            assertThrows(IllegalArgumentException.class, () -> Recipient.validateIbe(withC2(cipher, 17), true));
        }
    }

    private static ASN1Sequence withC2(ASN1Sequence cipher, int length) {
        return seq(cipher.getObjectAt(0), cipher.getObjectAt(1), cipher.getObjectAt(2),
                new DEROctetString(new byte[length]));
    }

    @Test
    void strictFramingAndIdentityBounds() {
        byte[] input = GmMessage.data(Profile.SM9, MESSAGE).encoded();
        assertThrows(IllegalArgumentException.class, () -> GmMessage.parse(Arrays.copyOf(input, input.length + 1)));
        for (int n = 0; n < input.length; n++) {
            byte[] shortValue = Arrays.copyOf(input, n);
            assertThrows(IllegalArgumentException.class, () -> GmMessage.parse(shortValue));
        }
        assertThrows(IllegalArgumentException.class, () -> read(new byte[]{4, (byte) 0x81, 1, 0}));
        assertThrows(IllegalArgumentException.class, () -> read(new byte[]{4, (byte) 0x84, -1, -1, -1, -1}));
        byte[] nested = {5, 0};
        for (int i = 0; i < 30; i++) nested = org.bouncycastle.util.Arrays.concatenate(
                new byte[]{48, (byte) nested.length}, nested);
        byte[] bad = nested;
        assertThrows(IllegalArgumentException.class, () -> read(bad));
        assertThrows(IllegalArgumentException.class,
                () -> MessageIdentity.sm2(new byte[]{48, 0}, BigInteger.ONE.shiftLeft(159)));
        assertThrows(IllegalArgumentException.class, () -> MessageIdentity.sm9(BINARY_ID, "20260230000000Z"));
    }

    @Test
    void explicitBerReaderAllowsOnlyNonSignedContainers() throws Exception {
        byte[] canonical = fixture("sm9-b6.der");
        byte[] indefinite = Arrays.copyOf(canonical, canonical.length + 4);
        indefinite[1] = (byte) 128;
        indefinite[15] = (byte) 128;
        assertThrows(IllegalArgumentException.class, () -> GmMessage.parse(indefinite));
        GmMessage normalized = GmMessage.parseBer(indefinite);
        assertArrayEquals(canonical, normalized.encoded());
        assertTrue(normalized.verifyDigest(null));
        assertThrows(IllegalArgumentException.class,
                () -> GmMessage.parseBer(Arrays.copyOf(indefinite, indefinite.length - 1)));
        assertThrows(IllegalArgumentException.class, () -> GmMessage.parseBer(fixture("sm2-a4.der")));
        byte[] tooMany = new byte[4 + 2 * 257];
        tooMany[0] = 48;
        tooMany[1] = (byte) 130;
        tooMany[2] = 2;
        tooMany[3] = 2;
        for (int i = 4; i < tooMany.length; i += 2) tooMany[i] = 5;
        assertThrows(IllegalArgumentException.class, () -> read(tooMany));
    }

    @Test
    void sm2SignatureAndAgreement() throws Exception {
        SM2KeyPair keys = new SM2().generateKeyPair();
        Signer signer = Signer.sm2(A, keys.privateKey(), SM2.DEFAULT_USER_ID);
        Verifier verifier = Verifier.sm2(A, keys.publicKey(), SM2.DEFAULT_USER_ID);
        for (boolean attrs : new boolean[]{true, false}) {
            GmMessage signed = signer.sign(MESSAGE, true, attrs);
            assertTrue(verifier.verify(signed, MESSAGE));
            assertFalse(verifier.verify(signed, BINARY_ID));
            assertFalse(Verifier.sm2(A, keys.publicKey(), "other").verify(signed, MESSAGE));
            assertFalse(Verifier.sm2(B, keys.publicKey(), SM2.DEFAULT_USER_ID).verify(signed, MESSAGE));
        }
        for (byte[] id : new byte[][]{new byte[0], BINARY_ID}) {
            GmMessage message = Signer.sm2Exact(A, keys.privateKey(), id).sign(MESSAGE, false, true);
            assertTrue(Verifier.sm2Exact(A, keys.publicKey(), id).verify(message, null));
            assertFalse(verifier.verify(message, null));
        }
        Signer second = Signer.sm2(B, keys.privateKey(), "Bob");
        GmMessage both = Signatures.sign(MESSAGE, false, true, signer, second);
        Verifier bob = Verifier.sm2(B, keys.publicKey(), "Bob");
        assertFalse(verifier.verify(both, null));
        assertFalse(Signatures.verifyAll(both, null, bob, bob));
        assertTrue(Signatures.verifyAll(both, null, bob, verifier));
        RecipientKey receiver = RecipientKey.sm2(A, keys.privateKey());
        GmMessage sealed = Envelopes.signAndSealAll(new Signer[]{signer, second}, 1, true,
                MESSAGE, Recipient.sm2(A, keys.publicKey()));
        assertThrows(IllegalArgumentException.class, () -> Envelopes.openSigned(sealed, receiver, verifier, 1));
        assertArrayEquals(MESSAGE, Envelopes.openSignedAll(sealed, receiver, 1, bob, verifier));
        assertThrows(IllegalArgumentException.class, () -> Signatures.sign(MESSAGE, false, false, signer, signer));
        byte[] point = Hex.decode(keys.publicKey());
        GmMessage agreement = AgreementInfo.sm2(point, fixture("sm2-cert.der"), BINARY_ID);
        AgreementInfo info = AgreementInfo.from(agreement);
        assertArrayEquals(BINARY_ID, info.userId());
        assertArrayEquals(point, info.point());
        assertArrayEquals(fixture("sm2-cert.der"), info.certificate());
    }

    @Test
    void sm2MultipleRecipientsAndAuthAttrs() {
        SM2KeyPair a = new SM2().generateKeyPair();
        SM2KeyPair b = new SM2().generateKeyPair();
        Recipient first = Recipient.sm2(A, a.publicKey());
        Recipient second = Recipient.sm2(B, b.publicKey());
        RecipientKey firstKey = RecipientKey.sm2(A, a.privateKey());
        RecipientKey secondKey = RecipientKey.sm2(B, b.privateKey());
        assertThrows(IllegalArgumentException.class, () -> Envelopes.seal(MESSAGE, first, first));
        GmMessage ordinary = Envelopes.seal(MESSAGE, first, second);
        assertArrayEquals(MESSAGE, Envelopes.open(ordinary, firstKey));
        assertArrayEquals(MESSAGE, Envelopes.open(ordinary, secondKey));
        ASN1Sequence info = ASN1Sequence.getInstance(ordinary.fields().getObjectAt(2));
        GmMessage shared = GmMessage.wrap(Profile.SM2, MessageType.ENVELOPED_DATA,
                seq(integer(2), ordinary.fields().getObjectAt(1),
                        seq(info.getObjectAt(0), info.getObjectAt(1), info.getObjectAt(2), implicit(1, octets(MESSAGE)))));
        assertArrayEquals(MESSAGE, EncryptedContentInfo.from(shared).sharedInfo1());
        assertThrows(IllegalArgumentException.class, () -> Envelopes.open(shared, firstKey));
        assertThrows(IllegalArgumentException.class, () -> Envelopes.openAuthenticated(ordinary, firstKey));
        Signer signer = Signer.sm2(A, a.privateKey(), "Alice");
        Verifier verifier = Verifier.sm2(A, a.publicKey(), "Alice");
        GmMessage signed = Envelopes.signAndSeal(signer, 1, true, MESSAGE, second);
        assertArrayEquals(MESSAGE, Envelopes.openSigned(signed, secondKey, verifier, 1));
        assertThrows(IllegalArgumentException.class, () -> Envelopes.open(signed, secondKey));
        assertThrows(IllegalArgumentException.class, () -> Envelopes.signAndSeal(signer, 2, false, MESSAGE, second));
        byte[] attrs = encode(new DERSet(seq(oid("1.2.3.4"), new DERSet(octets(BINARY_ID)))));
        for (SM4CipherMode mode : new SM4CipherMode[]{SM4CipherMode.CCM, SM4CipherMode.GCM}) {
            for (byte[] data : new byte[][]{MESSAGE, new byte[0]}) {
                GmMessage auth = Envelopes.authenticate(mode, attrs, data, first, second);
                assertArrayEquals(data, Envelopes.openAuthenticated(auth, firstKey, mode, attrs));
                assertArrayEquals(attrs, Envelopes.authenticatedAttributes(auth));
                assertThrows(IllegalArgumentException.class, () -> Envelopes.openAuthenticated(auth, firstKey));
                assertThrows(IllegalArgumentException.class,
                        () -> Envelopes.openAuthenticated(auth, firstKey, mode, 12, attrs));
                byte[] bad = auth.encoded();
                bad[bad.length - 1] ^= 1;
                GmMessage altered = GmMessage.parse(bad);
                assertThrows(IllegalArgumentException.class, () -> Envelopes.openAuthenticated(altered, secondKey, mode, attrs));
            }
        }
    }

    @Test
    void sm9SignSealKemAndDirectIbePreserveBinaryIds() {
        try (SM9SignMasterKey sig = SM9.generateSignMasterKey();
             SM9SignKey signing = sig.extractKeyForId(BINARY_ID);
             SM9EncMasterKey enc = SM9.generateEncMasterKey();
             SM9EncKey bob = enc.extractKeyForId(MESSAGE);
             SM9EncKey alice = enc.extractKeyForId(BINARY_ID)) {
            Signer signer = Signer.sm9(ALICE, signing);
            Verifier verifier = Verifier.sm9(ALICE, sig);
            assertTrue(verifier.verify(signer.sign(MESSAGE, false, true), null));
            assertTrue(verifier.verify(signer.sign(MESSAGE, true, false), MESSAGE));
            assertThrows(IllegalArgumentException.class, () -> Signer.sm9(BOB, signing));
            RecipientKey receiver = RecipientKey.sm9(BOB, bob);
            Recipient kem = Recipient.kem(BOB, enc);
            Recipient ibe = Recipient.sm9(BOB, enc);
            Recipient other = Recipient.sm9(ALICE, enc);
            assertThrows(IllegalArgumentException.class, () -> Envelopes.seal(MESSAGE, kem, other));
            GmMessage direct = Envelopes.encryptSm9(enc, BOB, MESSAGE);
            assertArrayEquals(MESSAGE, Envelopes.decryptSm9(direct, bob));
            GmMessage multi = Envelopes.seal(MESSAGE, ibe, other);
            assertArrayEquals(MESSAGE, Envelopes.open(multi, receiver));
            assertArrayEquals(MESSAGE, Envelopes.open(multi, RecipientKey.sm9(ALICE, alice)));
            for (Recipient recipient : new Recipient[]{kem, ibe}) {
                GmMessage auth = Envelopes.authenticate(SM4CipherMode.GCM, null, MESSAGE, recipient);
                assertArrayEquals(MESSAGE, Envelopes.openAuthenticated(auth, receiver));
                for (int version : new int[]{1, 2}) {
                    GmMessage signed = Envelopes.signAndSeal(signer, version, true, MESSAGE, recipient);
                    assertArrayEquals(MESSAGE, Envelopes.openSigned(signed, receiver, verifier, version));
                    assertThrows(IllegalArgumentException.class,
                            () -> Envelopes.openSigned(signed, receiver, verifier, 3 - version));
                    Verifier wrong = Verifier.sm9(BOB, sig);
                    assertThrows(IllegalArgumentException.class, () -> Envelopes.openSigned(signed, receiver, wrong, version));
                }
            }
        }
    }

    @Test
    void sm9KeyAgreementWithTwoEncodedIdentifiers() {
        try (SM9EncMasterKey enc = SM9.generateEncMasterKey();
             SM9EncKey alice = enc.extractKeyForId(BINARY_ID);
             SM9EncKey bob = enc.extractKeyForId(MESSAGE);
             SM9KeyExchange first = SM9.keyExchangeForId(alice, MESSAGE, true, 16, true, false);
             SM9KeyExchange second = SM9.keyExchangeForId(bob, BINARY_ID, false, 16, true, true)) {
            GmMessage message = AgreementInfo.sm9(first.publicPoint(), ALICE, BOB, 3);
            AgreementInfo a = AgreementInfo.from(message);
            assertEquals(4, message.fields().size());
            assertEquals(3, a.hid());
            assertEquals(ALICE, a.initiator());
            assertEquals(BOB, a.responder());
            AgreementInfo b = AgreementInfo.from(AgreementInfo.sm9(second.publicPoint(), ALICE, BOB, 3));
            byte[] s1 = second.receive(a.point(), new byte[0]);
            second.confirm(first.receive(b.point(), s1));
            assertArrayEquals(first.keyBytes(), second.keyBytes());
            assertEquals(2, AgreementInfo.from(AgreementInfo.sm9(a.point(), ALICE, BOB, 2)).hid());
        }
    }
}
