import cn.gmkit.sm9.*;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/** Java 8 consumer of the public v2 API. LegacyPeer supplies the v1 file fixtures. */
public final class PublicPeer extends LegacyPeer {
    private static final byte[] EMPTY = new byte[0];
    private static final Map<String, Sm9CipherScheme> MODES = new LinkedHashMap<>();
    static {
        MODES.put("xor", Sm9CipherScheme.KDF_STREAM_XOR);
        MODES.put("ecb", Sm9CipherScheme.SM4_ECB_PKCS7);
        MODES.put("cbc-zero", Sm9CipherScheme.SM4_CBC_ZERO_IV);
        MODES.put("cbc-prefix", Sm9CipherScheme.SM4_CBC_PREFIXED_IV);
    }

    private static SM9EncryptOptions encryptOptions(Sm9CipherScheme scheme, boolean compressed) {
        return new SM9EncryptOptions(scheme, Sm9MacMode.STANDARD_SM3, compressed);
    }

    private static SM9DecryptOptions decryptOptions(Sm9CipherScheme scheme) {
        return new SM9DecryptOptions(scheme, Sm9DecryptMacPolicy.STRICT_STANDARD_SM3);
    }

    private static byte[] unhex(String text) {
        check(text != null && !text.isEmpty() && text.length() % 2 == 0);
        byte[] data = new byte[text.length() / 2];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) Integer.parseInt(text.substring(i * 2, i * 2 + 2), 16);
        }
        return data;
    }

    private static void send(PrintWriter out, byte[] data) {
        for (byte b : data) {
            out.print(Character.forDigit((b & 255) >>> 4, 16));
            out.print(Character.forDigit(b & 15, 16));
        }
        out.println();
        check(!out.checkError());
    }

    private static void exchange(SM9EncKey own, boolean initiator) throws Exception {
        String role = initiator ? "kex-responder" : "kex-initiator";
        String peer = initiator ? "Bob" : "Alice";
        try (SM9KeyExchange session = SM9.keyExchange(own, peer, initiator, 32, true, true)) {
            Process rust = new ProcessBuilder(System.getProperty("sm9.cli"), dir.toString(), role)
                .redirectError(ProcessBuilder.Redirect.INHERIT).start();
            try (BufferedReader in = new BufferedReader(new InputStreamReader(rust.getInputStream(), StandardCharsets.US_ASCII));
                 PrintWriter out = new PrintWriter(new OutputStreamWriter(rust.getOutputStream(), StandardCharsets.US_ASCII), true)) {
                send(out, session.publicPoint());
                byte[] point = unhex(in.readLine());
                reject(session::keyBytes);
                if (initiator) {
                    send(out, session.receive(point, unhex(in.readLine())));
                } else {
                    send(out, session.receive(point, EMPTY));
                    reject(session::keyBytes);
                    session.confirm(unhex(in.readLine()));
                }
                same(session.keyBytes(), unhex(in.readLine()));
                check(rust.waitFor(20, TimeUnit.SECONDS) && rust.exitValue() == 0);
            } finally {
                rust.destroyForcibly();
            }
        }
        System.out.println("interop-kex-" + (initiator ? "initiator" : "responder") + " pass " + own.getId());
    }

    private static boolean exercise(String id, String value, SM9EncMasterKey master,
                                    SM9EncKey alice, SM9EncKey bob) throws Exception {
        if ("kem-blob".equals(id)) {
            byte[] raw = unhex(value);
            byte[] blob = read("blob.der");
            byte[] archive = read("package.der");
            same(blob, SM9KeyPackage.toDer(raw));
            same(raw, SM9KeyPackage.fromDer(blob));
            try (Sm9KemEncapsulation local = SM9KeyPackage.decode(archive)) {
                same(local.keyBytes(), read("local.key"));
                same(local.ciphertextBytes(), raw);
                same(local.ciphertextDer(), blob);
                same(SM9KeyPackage.encode(local), archive);
            }
            return true;
        }
        if (id.startsWith("kem-reject-")) {
            byte[] raw = unhex(value);
            return accepted(() -> SM9.kemDecapsulate(bob, raw, 32));
        }
        if (id.startsWith("kem-")) {
            int length = Integer.parseInt(value);
            try (Sm9KemEncapsulation result = SM9.kemEncapsulate(master, "Bob", length, true)) {
                check(result.ciphertextBytes().length == 33 && result.keyBytes().length == length);
                same(result.keyBytes(), SM9.kemDecapsulate(bob, result.ciphertextBytes(), length));
            } catch (SM9Exception rejected) {
                return false;
            }
            return true;
        }
        if (id.startsWith("kex-")) {
            int length = Integer.parseInt(value);
            try (SM9KeyExchange a = SM9.keyExchange(alice, "Bob", true, length, false, true);
                 SM9KeyExchange b = SM9.keyExchange(bob, "Alice", false, length, false, false)) {
                byte[] ra = a.publicPoint();
                byte[] rb = b.publicPoint();
                same(EMPTY, a.receive(rb, EMPTY));
                same(EMPTY, b.receive(ra, EMPTY));
                check(a.keyBytes().length == length);
                same(a.keyBytes(), b.keyBytes());
            } catch (SM9Exception rejected) {
                return false;
            }
            return true;
        }
        if ("der-too-large".equals(id)) {
            int n = Integer.parseInt(value);
            check(n == SM9.MAX_SINGLE_IBE_CIPHERTEXT_BYTES + 1);
            return accepted(() -> SM9.decrypt(bob, new byte[n], SM9DecryptOptions.defaults()));
        }
        boolean tamper = id.startsWith("tamper-");
        Sm9CipherScheme mode = MODES.get(id.substring(id.indexOf('-') + 1));
        check((tamper || id.startsWith("ibe-")) && mode != null);
        byte[] message = unhex(value);
        byte[] cipher = SM9.encrypt(master, "Bob", message, encryptOptions(mode, false));
        SM9DecryptOptions options = decryptOptions(mode);
        same(message, SM9.decrypt(bob, cipher, options));
        if (tamper) {
            cipher[cipher.length - 1] ^= 1;
            return accepted(() -> SM9.decrypt(bob, cipher, options));
        }
        return true;
    }

    // Only rejection of the operation under test counts, never a fixture setup failure.
    private static boolean accepted(Runnable action) {
        try {
            action.run();
            return true;
        } catch (SM9Exception rejected) {
            return false;
        }
    }

    private static void cases() throws Exception {
        try (SM9EncMasterKey master = SM9EncMasterKey.fromEncryptedPem(PASS, read("enc-master.pem"));
             SM9EncKey alice = master.extractKey("Alice");
             SM9EncKey bob = SM9EncKey.fromEncryptedPem(PASS, read("enc-user.pem"), "Bob")) {
            for (String line : Files.readAllLines(dir.resolve("cases.txt"), StandardCharsets.US_ASCII)) {
                String[] fields = line.split(" ", -1);
                check(fields.length == 2);
                boolean accepted = exercise(fields[0], fields[1], master, alice, bob);
                System.out.println(fields[0] + (accepted ? " pass " : " reject ") + fields[1]);
            }
            exchange(alice, true);
            exchange(bob, false);
        }
    }

    private static void interop(boolean producing) throws Exception {
        try (SM9SignMasterKey sm = SM9SignMasterKey.fromEncryptedPem(PASS, read("sign-master.pem"));
             SM9SignMasterKey sp = SM9SignMasterKey.fromPublicPem(read("sign-public.pem"));
             SM9SignKey sk = SM9SignKey.fromEncryptedPem(PASS, read("sign-user.pem"), "Alice");
             SM9EncMasterKey em = SM9EncMasterKey.fromEncryptedPem(PASS, read("enc-master.pem"));
             SM9EncMasterKey ep = SM9EncMasterKey.fromPublicPem(read("enc-public.pem"));
             SM9EncKey bob = SM9EncKey.fromEncryptedPem(PASS, read("enc-user.pem"), "Bob")) {
            same(sm.toPublicPem(false), sp.toPublicPem(false));
            same(em.toPublicPem(false), ep.toPublicPem(false));
            check(SM9.verify(sp, "Alice", MSG, read("sig.der")));
            check(SM9.verify(sm, "Alice", MSG, SM9.sign(sk, MSG, true)));
            byte[] legacy = read("legacy.der");
            same(MSG, SM9.decrypt(bob, legacy));
            reject(() -> SM9.decrypt(bob, legacy, SM9DecryptOptions.defaults()));
            for (Map.Entry<String, Sm9CipherScheme> entry : MODES.entrySet()) {
                String path = entry.getKey() + ".der";
                if (producing) write(path, SM9.encrypt(ep, "Bob", MSG, encryptOptions(entry.getValue(), false)));
                same(MSG, SM9.decrypt(bob, read(path), decryptOptions(entry.getValue())));
            }
            if (producing) {
                write("sign-master.pem", sm.toEncryptedPem(PASS));
                write("sign-public.pem", sp.toPublicPem(false));
                write("sign-user.pem", sk.toEncryptedPem(PASS));
                write("enc-master.pem", em.toEncryptedPem(PASS));
                write("enc-public.pem", ep.toPublicPem(false));
                write("enc-user.pem", bob.toEncryptedPem(PASS));
                try (Sm9KemEncapsulation result = SM9.kemEncapsulate(ep, "Bob", 32)) {
                    write("kem.raw", result.ciphertextBytes());
                    write("kem.key", result.keyBytes());
                }
                write("compressed.der", SM9.encrypt(ep, "Bob", MSG, encryptOptions(Sm9CipherScheme.KDF_STREAM_XOR, true)));
                write("extended.der", SM9.encrypt(ep, "Bob", new byte[256], SM9EncryptOptions.defaults()));
                same(MSG, SM9.decrypt(bob, read("compressed.der"), SM9DecryptOptions.defaults()));
                same(new byte[256], SM9.decrypt(bob, read("extended.der"), SM9DecryptOptions.defaults()));
            }
            same(read("kem.key"), SM9.kemDecapsulate(bob, read("kem.raw"), 32));
        }
        System.out.println(producing ? "interop-pem-write pass 6" : "interop-pem-read pass 6");
    }

    public static void main(String[] args) throws Exception {
        dir = Paths.get(args[0]);
        if (!SM9.isAvailable()) throw new AssertionError(SM9.nativeLoadErrorMessage());
        check(SM9.nativeVersion().contains(args[2]));
        check(SM9.capabilityLevel() == 2 && SM9.nativeAbiVersion() == ("Pure-Java".equals(args[2]) ? 0 : 2));
        switch (args[1]) {
            case "produce": interop(true); break;
            case "consume": interop(false); break;
            case "cases": cases(); break;
            default: throw new AssertionError(args[1]);
        }
    }
}
