import cn.gmkit.sm9.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Compiled only against the published 0.10.3 API. All keys are disposable test keys. */
public class LegacyPeer {
    static final byte[] MSG = "gmkit-sm9".getBytes(StandardCharsets.UTF_8);
    static final String PASS = "test-pass";
    static Path dir;
    static String pem(String type) { return dir.resolve(type + ".pem").toString(); }
    static byte[] read(String name) throws Exception { return Files.readAllBytes(dir.resolve(name)); }
    static void write(String name, byte[] data) throws Exception { Files.write(dir.resolve(name), data); }
    static void check(boolean ok) { if (!ok) throw new AssertionError(); }
    static void same(byte[] a, byte[] b) { check(Arrays.equals(a, b)); }
    static void reject(Runnable action) {
        try { action.run(); } catch (SM9Exception expected) { return; }
        throw new AssertionError("unexpected acceptance");
    }

    static void produce() throws Exception {
        try (SM9SignMasterKey sm = SM9.generateSignMasterKey();
             SM9SignKey sk = sm.extractKey("Alice");
             SM9EncMasterKey em = SM9.generateEncMasterKey();
             SM9EncKey ek = em.extractKey("Bob")) {
            sm.exportEncryptedMasterKeyInfoPem(PASS, pem("sign-master"));
            sm.exportPublicMasterKeyPem(pem("sign-public"));
            sk.exportEncryptedPrivateKeyInfoPem(PASS, pem("sign-user"));
            em.exportEncryptedMasterKeyInfoPem(PASS, pem("enc-master"));
            em.exportPublicMasterKeyPem(pem("enc-public"));
            ek.exportEncryptedPrivateKeyInfoPem(PASS, pem("enc-user"));
            write("sig.der", SM9.sign(sk, MSG));
            write("legacy.der", SM9.encrypt(em, "Bob", MSG));
            for (int size : new int[] { 0, 1, 255, 256 }) {
                byte[] plain = new byte[size];
                if (size == 0 || size > 255) {
                    reject(() -> SM9.encrypt(em, "Bob", plain));
                    reject(() -> em.encrypt(plain, "Bob"));
                    System.out.println("legacy-" + size + " reject");
                } else {
                    byte[] ct = em.encrypt(plain, "Bob");
                    check(ct.length <= 367);
                    same(plain, SM9.decrypt(ek, ct));
                    write(size + ".der", ct);
                    System.out.println("legacy-" + size + " pass");
                }
            }
        }
    }

    static void consume() throws Exception {
        try (SM9SignMasterKey sm = SM9SignMasterKey.importEncryptedMasterKeyInfoPem(PASS, pem("sign-master"));
             SM9SignMasterKey sp = SM9SignMasterKey.importPublicMasterKeyPem(pem("sign-public"));
             SM9SignKey sk = SM9SignKey.importEncryptedPrivateKeyInfoPem(PASS, pem("sign-user"), "Alice");
             SM9EncMasterKey em = SM9EncMasterKey.importEncryptedMasterKeyInfoPem(PASS, pem("enc-master"));
             SM9EncMasterKey ep = SM9EncMasterKey.importPublicMasterKeyPem(pem("enc-public"));
             SM9EncKey ek = SM9EncKey.importEncryptedPrivateKeyInfoPem(PASS, pem("enc-user"), "Bob")) {
            check(SM9.verify(sp, "Alice", MSG, read("sig.der")));
            check(SM9.verify(sm, "Alice", MSG, SM9.sign(sk, MSG)));
            check(!SM9.verify(sp, "Bob", MSG, read("sig.der")));
            same(MSG, ek.decrypt(read("legacy.der")));
            same(MSG, ek.decrypt(SM9.encrypt(ep, "Bob", MSG)));
            same(MSG, ek.decrypt(SM9.encrypt(em, "Bob", MSG)));
            for (int size : new int[] {1, 255}) {
                if (Files.exists(dir.resolve(size + ".der"))) same(new byte[size], ek.decrypt(read(size + ".der")));
            }
            for (String name : new String[] {"xor", "compressed", "extended"}) {
                if (!Files.exists(dir.resolve(name + ".der"))) continue;
                byte[] ct = read(name + ".der");
                if (name.equals("xor") && Boolean.getBoolean("peer.dual")) same(MSG, ek.decrypt(ct));
                else reject(() -> ek.decrypt(ct));
            }
        }
    }

    static void setup(String[] args) {
        dir = Paths.get(args[0]);
        System.out.println(args[1] + " " + SM9.nativeVersion() + " " + SM9.nativePlatform());
        if (!SM9.isAvailable()) throw new AssertionError(SM9.nativeLoadErrorMessage());
        check(SM9.nativeVersion().contains(args[2]));
    }
    public static void main(String[] args) throws Exception {
        setup(args);
        if ("produce".equals(args[1])) produce();
        else if ("consume".equals(args[1])) consume();
        else throw new AssertionError(args[1]);
    }
}
