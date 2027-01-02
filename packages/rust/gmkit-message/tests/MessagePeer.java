import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.message.*;
import cn.gmkit.sm9.SM9EncMasterKey;
import cn.gmkit.sm9.SM9SignMasterKey;

import java.io.*;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;

/** Java side of the Rust integration test. Keys exist only for one test process. */
class MessagePeer {
    static final DataInputStream in = new DataInputStream(System.in);
    static final DataOutputStream out = new DataOutputStream(System.out);

    static byte[] read() throws IOException {
        int size = in.readInt();
        if (size < 0 || size > GmMessage.MAX_ENCODED_SIZE) throw new IOException("field length");
        byte[] bytes = new byte[size];
        in.readFully(bytes);
        return bytes;
    }

    static GmMessage exchange(GmMessage generated) throws IOException {
        byte[] input = read();
        GmMessage fromRust = GmMessage.parse(input);
        check(fromRust.profile() == generated.profile() && fromRust.type() == generated.type());
        check(Arrays.equals(input, fromRust.encoded()));
        byte[] reply = generated.encoded();
        out.writeInt(reply.length);
        out.write(reply);
        return fromRust;
    }

    static void check(boolean ok) {
        if (!ok) throw new AssertionError("message interoperability");
    }

    // Synthetic sequences only. The test policy never trusts these fields.
    static GmMessage exchangeMaterials(GmMessage generated) throws IOException {
        byte[] credentials = HexFormat.of().parseHex("a0053003020101");
        byte[] revocations = HexFormat.of().parseHex("a1053003020102");
        GmMessage signed = exchange(Signatures.withMaterials(generated, credentials, revocations));
        check(Signatures.signerIdentities(signed).size() == 1);
        check(Arrays.equals(credentials, Signatures.credentials(signed)));
        check(Arrays.equals(revocations, Signatures.revocations(signed)));
        return signed;
    }

    static void run(Profile p, Signer signer, Verifier verifier, Recipient recipient,
                    RecipientKey receiver, GmMessage agreement) throws IOException {
        byte[] msg = read(), key = read(), attrs = read();
        check(Arrays.equals(msg, exchange(GmMessage.data(p, msg)).content()));
        for (boolean detached : new boolean[]{false, true}) {
            byte[] external = detached ? msg : null;
            check(exchange(GmMessage.digested(p, msg, detached)).verifyDigest(external));
            for (boolean signedAttrs : new boolean[]{false, true}) {
                check(verifier.verify(exchange(signer.sign(msg, detached, signedAttrs)), external));
            }
        }
        GmMessage signed = exchangeMaterials(signer.sign(msg, false, true));
        check(Signatures.verifyWithPolicy(signed, null, ignored -> false, verifier)
                == Signatures.VerificationResult.UNTRUSTED);
        check(Arrays.equals(msg, Envelopes.decrypt(exchange(Envelopes.encrypt(p, key, msg)), key)));
        check(Arrays.equals(msg, Envelopes.open(exchange(Envelopes.seal(msg, recipient)), receiver)));
        for (SM4CipherMode mode : new SM4CipherMode[]{SM4CipherMode.GCM, SM4CipherMode.CCM}) {
            byte[] aad = mode == SM4CipherMode.GCM ? null : attrs;
            var received = exchange(Envelopes.authenticate(mode, aad, msg, recipient));
            check(Arrays.equals(msg, Envelopes.openAuthenticated(received, receiver, mode, aad)));
        }
        for (int version = 1; version <= (p == Profile.SM2 ? 1 : 2); ++version) {
            var generated = Envelopes.signAndSeal(signer, version, true, msg, recipient);
            var received = exchange(generated);
            check(Arrays.equals(msg, Envelopes.openSigned(received, receiver, verifier, version)));
            var augmented = exchangeMaterials(generated);
            check(Arrays.equals(received.encoded(), Signatures.withMaterials(augmented, null, null).encoded()));
            check(Arrays.equals(msg, Envelopes.openSigned(augmented, receiver, verifier, version)));
        }
        check(Arrays.equals(agreement.encoded(), exchange(agreement).encoded()));
    }

    public static void main(String[] args) throws Exception {
        var hex = HexFormat.of();
        String sk = hex.formatHex(read()), pk = hex.formatHex(read());
        String encSk = hex.formatHex(read()), encPk = hex.formatHex(read());
        var alice = MessageIdentity.sm2(new byte[]{48,0}, BigInteger.ONE);
        var bob = MessageIdentity.sm2(new byte[]{48,0}, BigInteger.valueOf(128));
        run(Profile.SM2, Signer.sm2(alice, sk, "user"), Verifier.sm2(alice, pk, "user"),
            Recipient.sm2(bob, encPk), RecipientKey.sm2(bob, encSk), AgreementInfo.sm2(read(), read(), new byte[]{1,2}));
        for (byte[] id : new byte[][]{new byte[0], new byte[]{0,-128,-1}}) {
            var signed = exchange(Signer.sm2Exact(alice, sk, id).sign(read(), false, true));
            check(Verifier.sm2Exact(alice, pk, id).verify(signed, null));
        }
        String start = "20260101000000Z";
        var a = MessageIdentity.sm9(new byte[]{65,0,-1}, start);
        var b = MessageIdentity.sm9(new byte[]{66,0,-128}, start);
        try (var sign = SM9SignMasterKey.fromEncryptedPem("test-only", read());
             var enc = SM9EncMasterKey.fromEncryptedPem("test-only", read());
             var user = sign.extractKeyForId(a.identityData());
             var receiver = enc.extractKeyForId(b.identityData())) {
            run(Profile.SM9, Signer.sm9(a, user), Verifier.sm9(a, sign), Recipient.sm9(b, enc),
                RecipientKey.sm9(b, receiver), AgreementInfo.sm9(read(), a, b, 3));
            var key = RecipientKey.sm9(b, receiver);
            byte[] msg = read();
            check(Arrays.equals(msg, Envelopes.openAuthenticated(exchange(
                Envelopes.authenticate(SM4CipherMode.GCM, null, msg, Recipient.kem(b, enc))), key)));
            check(Arrays.equals(msg, Envelopes.decryptSm9(exchange(Envelopes.encryptSm9(enc, b, msg)), receiver)));
        }
        if (in.read() != -1) throw new IOException("unexpected trailing field");
        out.flush();
    }
}
