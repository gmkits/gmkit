import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.gm.GMObjectIdentifiers;
import org.bouncycastle.asn1.gm.SM9Signature;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.kems.SM9KEMExtractor;
import org.bouncycastle.crypto.kems.SM9KEMGenerator;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithID;
import org.bouncycastle.crypto.params.SM9EncMasterPrivateKeyParameters;
import org.bouncycastle.crypto.params.SM9EncMasterPublicKeyParameters;
import org.bouncycastle.crypto.params.SM9EncPrivateKeyParameters;
import org.bouncycastle.crypto.params.SM9SigMasterPublicKeyParameters;
import org.bouncycastle.crypto.params.SM9SigPrivateKeyParameters;
import org.bouncycastle.crypto.signers.SM9Signer;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.io.pem.PemReader;

/** Independent BC peer for the disposable keys in gmkit-sm9/examples/interop.rs. */
public final class BcPeer {
    private static final BouncyCastleProvider BC = new BouncyCastleProvider();
    private static final byte[] MSG = "gmkit-sm9".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ALICE = "Alice".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BOB = "Bob".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_BITS = 256;

    private static void check(boolean ok, String detail) {
        if (!ok) throw new AssertionError(detail);
    }

    private static byte[] pem(Path path) throws Exception {
        try (PemReader reader = new PemReader(Files.newBufferedReader(path, StandardCharsets.US_ASCII))) {
            return reader.readPemObject().getContent();
        }
    }

    private static byte[] point(ASN1Sequence seq, int index) {
        return ASN1BitString.getInstance(seq.getObjectAt(index)).getOctets();
    }

    // Only accept the profile emitted by the Rust fixture generator.
    private static byte[] userPoint(Path path, ASN1ObjectIdentifier usage, byte[] master) throws Exception {
        EncryptedPrivateKeyInfo encrypted = EncryptedPrivateKeyInfo.getInstance(pem(path));
        check(PKCSObjectIdentifiers.id_PBES2.equals(encrypted.getEncryptionAlgorithm().getAlgorithm()), "PBES2");
        PBES2Parameters params = PBES2Parameters.getInstance(encrypted.getEncryptionAlgorithm().getParameters());
        check(PKCSObjectIdentifiers.id_PBKDF2.equals(params.getKeyDerivationFunc().getAlgorithm()), "PBKDF2");
        PBKDF2Params kdf = PBKDF2Params.getInstance(params.getKeyDerivationFunc().getParameters());
        int rounds = kdf.getIterationCount().intValueExact();
        check(GMObjectIdentifiers.hmac_sm3.equals(kdf.getPrf().getAlgorithm())
            && rounds == 65536 && kdf.getKeyLength().intValueExact() == 16,
            "PBKDF2-HMAC-SM3 parameters");
        check(GMObjectIdentifiers.sms4_cbc.equals(params.getEncryptionScheme().getAlgorithm()), "SM4-CBC");
        byte[] iv = ASN1OctetString.getInstance(params.getEncryptionScheme().getParameters()).getOctets();
        PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(new SM3Digest());
        generator.init("test-pass".getBytes(StandardCharsets.US_ASCII), kdf.getSalt(), rounds);
        byte[] key = ((KeyParameter) generator.generateDerivedParameters(128)).getKey();
        Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS7Padding", BC);
        try {
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "SM4"), new IvParameterSpec(iv));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        byte[] plain = cipher.doFinal(encrypted.getEncryptedData());
        try {
            PrivateKeyInfo info = PrivateKeyInfo.getInstance(plain);
            check(usage.equals(info.getPrivateKeyAlgorithm().getAlgorithm()), "SM9 private key usage");
            ASN1Sequence pair = ASN1Sequence.getInstance(info.parsePrivateKey());
            check(pair.size() == 2 && Arrays.equals(master, point(pair, 1)), "SM9 master public key");
            return point(pair, 0);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    private static void signatures(Path dir) throws Exception {
        byte[] encoded = point(ASN1Sequence.getInstance(pem(dir.resolve("sign-public.pem"))), 0);
        SM9SigMasterPublicKeyParameters master = SM9SigMasterPublicKeyParameters.fromEncoded(encoded);
        // BC's lightweight signer consumes h || 04 || X || Y. GMKit uses SM9Signature DER.
        SM9Signature sig = SM9Signature.getInstance(Files.readAllBytes(dir.resolve("sig.der")));
        check(sig.getH().length == 32 && sig.getS().length == 65 && sig.getS()[0] == 4, "signature encoding");
        byte[] raw = org.bouncycastle.util.Arrays.concatenate(sig.getH(), sig.getS());
        SM9Signer signer = new SM9Signer();
        signer.init(false, new ParametersWithID(master, ALICE));
        signer.update(MSG, 0, MSG.length);
        check(signer.verifySignature(raw), "BC did not verify Rust signature");
        signer.init(false, new ParametersWithID(master, BOB));
        signer.update(MSG, 0, MSG.length);
        check(!signer.verifySignature(raw), "BC accepted the wrong signer identity");

        byte[] key = userPoint(dir.resolve("sign-user.pem"), GMObjectIdentifiers.sm9sign, encoded);
        SM9SigPrivateKeyParameters alice = SM9SigPrivateKeyParameters.fromEncoded(key, master, ALICE);
        Arrays.fill(key, (byte) 0);
        try {
            signer.init(true, alice);
            signer.update(MSG, 0, MSG.length);
            byte[] signed = signer.generateSignature();
            check(signed.length == 97 && signed[32] == 4, "BC signature encoding");
            SM9Signature response = new SM9Signature(Arrays.copyOf(signed, 32), Arrays.copyOfRange(signed, 32, 97));
            Files.write(dir.resolve("bc-sig.der"), response.getEncoded("DER"));
        } finally {
            alice.destroy();
        }
    }

    private static void kem(Path dir) throws Exception {
        byte[] encoded = point(ASN1Sequence.getInstance(pem(dir.resolve("enc-public.pem"))), 0);
        SM9EncMasterPublicKeyParameters master = SM9EncMasterPublicKeyParameters.fromEncoded(encoded);
        byte[] key = userPoint(dir.resolve("enc-user.pem"), GMObjectIdentifiers.sm9encrypt, encoded);
        SM9EncPrivateKeyParameters bob = SM9EncPrivateKeyParameters.fromEncoded(key, master, BOB,
            SM9EncMasterPrivateKeyParameters.HID, SM9EncPrivateKeyParameters.USAGE_KEM);
        Arrays.fill(key, (byte) 0);
        // BC's KEM sends X || Y. GMKit includes the uncompressed point prefix.
        try {
            byte[] raw = Files.readAllBytes(dir.resolve("kem.raw"));
            check(raw.length == 65 && raw[0] == 4, "Rust KEM encoding");
            byte[] secret = new SM9KEMExtractor(bob, KEY_BITS).extractSecret(Arrays.copyOfRange(raw, 1, 65));
            byte[] expected = Files.readAllBytes(dir.resolve("kem.key"));
            boolean match = MessageDigest.isEqual(secret, expected);
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(expected, (byte) 0);
            check(match, "BC KEM secret mismatch");
        } finally {
            bob.destroy();
        }
        SecretWithEncapsulation sealed = new SM9KEMGenerator(KEY_BITS, new SecureRandom())
            .generateEncapsulated(master.getUserPublicKey(BOB));
        try {
            byte[] xy = sealed.getEncapsulation();
            check(xy.length == 64, "BC KEM encoding");
            Files.write(dir.resolve("bc-kem.raw"), org.bouncycastle.util.Arrays.prepend(xy, (byte) 4));
            byte[] secret = sealed.getSecret();
            try {
                Files.write(dir.resolve("bc-kem.key"), secret);
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        } finally {
            sealed.destroy();
        }
    }

    public static void main(String[] args) throws Exception {
        Path dir = Paths.get(args[0]);
        System.out.println(BC.getInfo());
        signatures(dir);
        kem(dir);
    }
}
