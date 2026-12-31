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
import org.bouncycastle.asn1.gm.SM9Cipher;
import org.bouncycastle.asn1.gm.SM9Signature;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PBES2Parameters;
import org.bouncycastle.asn1.pkcs.PBKDF2Params;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.engines.SM9Engine;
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
    private static final byte[] LONG_MSG = "GMKit SM9 multi-block interop test data".getBytes(StandardCharsets.US_ASCII);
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

    private static SM9EncPrivateKeyParameters recipient(Path dir, int usage) throws Exception {
        byte[] encoded = point(ASN1Sequence.getInstance(pem(dir.resolve("enc-public.pem"))), 0);
        SM9EncMasterPublicKeyParameters master = SM9EncMasterPublicKeyParameters.fromEncoded(encoded);
        byte[] key = userPoint(dir.resolve("enc-user.pem"), GMObjectIdentifiers.sm9encrypt, encoded);
        try {
            return SM9EncPrivateKeyParameters.fromEncoded(key, master, BOB, SM9EncMasterPrivateKeyParameters.HID, usage);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static void kem(Path dir) throws Exception {
        SM9EncPrivateKeyParameters bob = recipient(dir, SM9EncPrivateKeyParameters.USAGE_KEM);
        SM9EncMasterPublicKeyParameters master = bob.getMasterPublicKey();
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

    // GMKit stores DER { EnType, BIT STRING 04|X|Y, C3, C2 }. BC's engine accepts X|Y|C3|C2.
    private static byte[] ibeWire(Path file, int type, int c2Length) throws Exception {
        SM9Cipher ct = SM9Cipher.getInstance(Files.readAllBytes(file));
        byte[] c1 = ct.getC1();
        check(ct.getEnType() == type && c1.length == 65 && c1[0] == 4
            && ct.getC3().length == 32 && ct.getC2().length == c2Length, "Rust IBE encoding " + file);
        return org.bouncycastle.util.Arrays.concatenate(Arrays.copyOfRange(c1, 1, 65), ct.getC3(), ct.getC2());
    }

    private static void exchangeCipher(Path dir, SM9EncPrivateKeyParameters bob,
                                       String name, int type, byte[] message) throws Exception {
        boolean stream = type == SM9Cipher.EN_TYPE_STREAM;
        int size = stream ? message.length : 16 * (1 + message.length / 16);
        SM9Engine engine = new SM9Engine(stream ? SM9Engine.Mode.STREAM : SM9Engine.Mode.SM4);
        engine.init(false, bob);
        byte[] input = ibeWire(dir.resolve(name), type, size);
        check(Arrays.equals(message, engine.processBlock(input, 0, input.length)), "BC decrypt " + name);

        engine.init(true, bob.getMasterPublicKey().getUserPublicKey(BOB));
        byte[] wire = engine.processBlock(message, 0, message.length);
        check(wire.length == 96 + size, "BC IBE encoding " + name);
        byte[] c1 = org.bouncycastle.util.Arrays.prepend(Arrays.copyOf(wire, 64), (byte) 4);
        SM9Cipher ciphertext = new SM9Cipher(type, c1, Arrays.copyOfRange(wire, 64, 96),
            Arrays.copyOfRange(wire, 96, wire.length));
        Files.write(dir.resolve("bc-" + name), ciphertext.getEncoded("DER"));
    }

    private static void reject(SM9Engine engine, byte[] input, String reason) throws Exception {
        try {
            engine.processBlock(input, 0, input.length);
            throw new AssertionError("Unexpected BC acceptance of " + reason);
        } catch (InvalidCipherTextException expected) {
            // The lightweight API uses the same checked exception for unsupported message sizes.
        }
    }

    private static void ibe(Path dir) throws Exception {
        SM9EncPrivateKeyParameters bob = recipient(dir, SM9EncPrivateKeyParameters.USAGE_DECRYPTION);
        SM9EncMasterPublicKeyParameters master = bob.getMasterPublicKey();
        SM9Engine stream = new SM9Engine(SM9Engine.Mode.STREAM);
        try {
            exchangeCipher(dir, bob, "xor.der", SM9Cipher.EN_TYPE_STREAM, MSG);
            exchangeCipher(dir, bob, "xor-long.der", SM9Cipher.EN_TYPE_STREAM, LONG_MSG);
            exchangeCipher(dir, bob, "ecb-long.der", SM9Cipher.EN_TYPE_SM4, LONG_MSG);
            stream.init(false, bob);
            byte[] legacy = ibeWire(dir.resolve("legacy.der"), SM9Cipher.EN_TYPE_STREAM, MSG.length);
            reject(stream, legacy, "legacy HMAC-SM3");
        } finally {
            bob.destroy();
        }

        // These are BC 1.87 API constraints, not protocol requirements.
        byte[] compressed = Files.readAllBytes(dir.resolve("compressed.der"));
        check(point(ASN1Sequence.getInstance(compressed), 1).length == 33, "compressed Rust C1");
        try {
            SM9Cipher.getInstance(compressed);
            throw new AssertionError("BC accepted compressed C1, update the interop profile");
        } catch (IllegalArgumentException expected) {
            // The same ciphertext has already passed decryption by Rust.
        }
        stream.init(true, master.getUserPublicKey(BOB));
        reject(stream, new byte[16], "16-byte STREAM plaintext");
        SM9Engine sm4 = new SM9Engine(SM9Engine.Mode.SM4);
        sm4.init(true, master.getUserPublicKey(BOB));
        reject(sm4, new byte[15], "15-byte SM4 plaintext");
        check(sm4.processBlock(new byte[16], 0, 16).length == 96 + 32, "BC SM4 boundary");
    }

    public static void main(String[] args) throws Exception {
        Path dir = Paths.get(args[0]);
        System.out.println(BC.getInfo());
        signatures(dir);
        kem(dir);
        ibe(dir.resolve("ibe"));
    }
}
