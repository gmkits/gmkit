import cn.gmkit.core.GmkitException;
import cn.gmkit.core.SM2CipherMode;
import cn.gmkit.core.SM2SignatureFormat;
import cn.gmkit.core.SM2SignatureInputFormat;
import cn.gmkit.core.SM4CipherMode;
import cn.gmkit.core.SM4Padding;
import cn.gmkit.integration.SM2Sm4Hybrid;
import cn.gmkit.integration.SM2Sm4HybridPayload;
import cn.gmkit.kdf.Hkdf;
import cn.gmkit.kdf.HkdfHash;
import cn.gmkit.kdf.Pbkdf2;
import cn.gmkit.sm2.SM2;
import cn.gmkit.sm2.SM2Ciphertexts;
import cn.gmkit.sm2.SM2KeyExchangeOptions;
import cn.gmkit.sm2.SM2KeyPair;
import cn.gmkit.sm2.SM2SignOptions;
import cn.gmkit.sm2.SM2VerifyOptions;
import cn.gmkit.sm3.SM3;
import cn.gmkit.sm4.SM4Options;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;

/** One ephemeral test peer. Binary stdout is reserved for the Rust test driver. */
public final class SmPeer {
    private static final DataInputStream IN = new DataInputStream(System.in);
    private static final DataOutputStream OUT = new DataOutputStream(System.out);
    private static final HexFormat HEX = HexFormat.of();
    private static final String RUST = "发起方-Rust";
    private static final String JAVA = "响应方-Java";
    private static final byte[] MESSAGE = "GMKit\0跨语言 SM2 + SM4 🧪".getBytes(StandardCharsets.UTF_8);
    private static final byte[] AAD = {0, -1, 42};
    private static final SM2 SM = new SM2();
    private static final SM2Sm4Hybrid HYBRID = new SM2Sm4Hybrid();

    private static byte[] read() throws IOException {
        byte[] field = new byte[IN.readUnsignedShort()];
        IN.readFully(field);
        return field;
    }

    private static void write(byte[] field) throws IOException {
        if (field.length > 65535) throw new IOException("Oversize test field");
        OUT.writeShort(field.length);
        OUT.write(field);
    }

    private static void check(boolean passed, String operation) {
        if (!passed) throw new AssertionError(operation);
    }

    // The Rust peer verifies each HMAC using its independently derived key.
    private static void sendProofAndClear(byte[] key) throws IOException {
        try {
            write(new SM3().hmac(key, MESSAGE));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static void sendKeyProofs(byte[] key) throws IOException {
        try {
            write(new SM3().hmac(key, MESSAGE));
            byte[] prk = Hkdf.extract(HkdfHash.SM3, key, AAD);
            try {
                write(new SM3().hmac(prk, MESSAGE));
                sendProofAndClear(Hkdf.expand(HkdfHash.SM3, prk, MESSAGE, 42));
            } finally {
                Arrays.fill(prk, (byte) 0);
            }
            sendProofAndClear(Hkdf.derive(HkdfHash.SM3, key, null, null, 42));
            sendProofAndClear(Pbkdf2.derive(HkdfHash.SM3, key, MESSAGE, 1000, 40));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private static void receive(String rustPublic, String javaPrivate) throws IOException {
        for (var format : new SM2SignatureInputFormat[]{SM2SignatureInputFormat.RAW, SM2SignatureInputFormat.DER}) {
            byte[] sig = read();
            var options = SM2VerifyOptions.builder().signatureFormat(format).userId(RUST).build();
            check(SM.verify(rustPublic, MESSAGE, sig, options), "Rust signature " + format);
            var wrong = SM2VerifyOptions.builder().signatureFormat(format).userId(JAVA).build();
            check(!SM.verify(rustPublic, MESSAGE, sig, wrong), "SM2 ID mismatch");
        }
        for (var mode : new SM2CipherMode[]{SM2CipherMode.C1C3C2, SM2CipherMode.C1C2C3}) {
            byte[] raw = read();
            byte[] der = read();
            check(Arrays.equals(raw, SM2Ciphertexts.decodeDer(der, mode)), "DER conversion " + mode);
            check(Arrays.equals(MESSAGE, SM.decrypt(javaPrivate, raw, mode)), "Rust ciphertext " + mode);
        }
        for (var mode : new SM4CipherMode[]{SM4CipherMode.GCM, SM4CipherMode.CCM}) {
            byte[] encryptedKey = read(), ciphertext = read(), nonce = read(), tag = read();
            byte[] aad = mode == SM4CipherMode.GCM ? null : AAD;
            check(nonce.length == 12 && tag.length == (aad == null ? 16 : 8), "Hybrid profile");
            var payload = new SM2Sm4HybridPayload(
                encryptedKey, ciphertext, nonce, aad, tag, mode, SM4Padding.NONE);
            check(Arrays.equals(MESSAGE, HYBRID.decrypt(javaPrivate, payload)), "Rust hybrid " + mode);
            tag[0] ^= 1;
            try {
                HYBRID.decrypt(javaPrivate, new SM2Sm4HybridPayload(
                    encryptedKey, ciphertext, nonce, aad, tag, mode, SM4Padding.NONE));
                throw new AssertionError("Accepted altered tag " + mode);
            } catch (GmkitException expected) {
                // A valid payload with one modified authentication bit must be rejected.
            }
        }
        check(IN.read() == -1, "Trailing Rust data");
    }

    private static void send(String rustPublic, String javaPrivate) throws IOException {
        for (var format : new SM2SignatureFormat[]{SM2SignatureFormat.RAW, SM2SignatureFormat.DER}) {
            var options = SM2SignOptions.builder().signatureFormat(format).userId(JAVA).build();
            write(SM.sign(javaPrivate, MESSAGE, options));
        }
        for (var mode : new SM2CipherMode[]{SM2CipherMode.C1C3C2, SM2CipherMode.C1C2C3}) {
            byte[] raw = SM.encrypt(rustPublic, MESSAGE, mode);
            write(raw);
            write(SM2Ciphertexts.encodeDer(raw, mode));
        }
        var ccm = SM4Options.builder().mode(SM4CipherMode.CCM).padding(SM4Padding.NONE)
            .aad(AAD).tagLength(8).build();
        for (var payload : new SM2Sm4HybridPayload[]{
                HYBRID.encrypt(rustPublic, MESSAGE), HYBRID.encrypt(rustPublic, MESSAGE, ccm)}) {
            write(payload.encryptedKey());
            write(payload.ciphertext());
            write(payload.iv());
            write(payload.tag());
        }
    }

    public static void main(String[] args) throws IOException {
        String rustPublic = HEX.formatHex(read());
        String rustEphemeral = HEX.formatHex(read());
        SM2KeyPair local = SM.generateKeyPair();
        SM2KeyPair ephemeral = SM.generateKeyPair();
        var exchange = SM.keyExchangeWithConfirmation(
            local.privateKey(), ephemeral.privateKey(), rustPublic, rustEphemeral,
            SM2KeyExchangeOptions.builder().initiator(false)
                .selfId(JAVA).peerId(RUST).keyBits(256).build());
        write(HEX.parseHex(local.publicKey()));
        write(HEX.parseHex(ephemeral.publicKey()));
        write(exchange.s1());
        OUT.flush();
        check(SM.confirmResponder(exchange.s2(), read()), "Rust S2 confirmation");
        receive(rustPublic, local.privateKey());
        sendKeyProofs(exchange.key());
        send(rustPublic, local.privateKey());
        OUT.flush();
    }
}
