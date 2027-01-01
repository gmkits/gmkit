package cn.gmkit.sm9;

import java.nio.file.Paths;

/** A fresh JVM for every combination. Never let another test preload a native module. */
public final class AbiProbe {
    public static void main(String[] args) {
        if ("exports".equals(args[0])) {
            SM9Exports.check(Paths.get(args[1]), false);
            return;
        }
        SM9Backend backend = SM9Dispatcher.backend();
        String result = SM9.isAvailable() + "/" + backend.nativeAbiVersion() + "/" + backend.capabilityLevel();
        if (!args[0].equals(result) || !SM9.nativeVersion().contains(args[1])) {
            throw new AssertionError(result + " " + SM9.nativeVersion() + " " + SM9.nativeLoadErrorMessage());
        }
        if (!SM9.isAvailable() && SM9.nativeLoadErrorMessage() == null) throw new AssertionError("no diagnostic");
        if (!SM9.isAvailable() && (SM9.nativeVersion().contains("GmSSL")
                || SM9.nativeVersion().contains("ABI "))) throw new AssertionError(SM9.nativeVersion());
        if (args.length == 2 && backend.nativeAbiVersion() == 1) {
            try (SM9SignMasterKey master = SM9.generateSignMasterKey();
                 SM9SignKey key = master.extractKey("Alice");
                 SM9Signature signer = new SM9Signature(true)) {
                byte[] message = {1, 2, 3};
                signer.update(message);
                try {
                    signer.sign(key, true);
                    throw new AssertionError("v1 accepted compression");
                } catch (SM9Exception expected) {
                    if (!SM9.verify(master, "Alice", message, signer.sign(key, false))
                            || !SM9.verify(master, "Alice", message, SM9.sign(key, message, false))) {
                        throw new AssertionError("v1 uncompressed signature failed");
                    }
                }
            }
            try (SM9EncMasterKey master = SM9.generateEncMasterKey();
                 SM9EncKey bob = master.extractKey("Bob")) {
                byte[] msg = {1, 2, 3};
                if (!java.util.Arrays.equals(msg, bob.decrypt(master.encrypt(msg, "Bob")))) {
                    throw new AssertionError("v1 interoperability failed");
                }
                try { SM9.kemEncapsulate(master, "Bob", 32); }
                catch (SM9Exception expected) { return; }
                throw new AssertionError("v1 accepted KEM");
            }
        }
        if (args.length == 2 && backend.nativeAbiVersion() == 2) {
            try (SM9EncMasterKey master = SM9.generateEncMasterKey();
                 SM9EncKey alice = master.extractKey("Alice");
                 SM9EncKey bob = master.extractKey("Bob");
                 Sm9KemEncapsulation kem = SM9.kemEncapsulate(master, "Bob", 32, true);
                 Sm9KemEncapsulation decoded = SM9KeyPackage.decode(SM9KeyPackage.encode(kem));
                 SM9KeyExchange a = SM9.keyExchange(alice, "Bob", true, 32, true, true);
                 SM9KeyExchange b = SM9.keyExchange(bob, "Alice", false, 32, true, false)) {
                if (!java.util.Arrays.equals(decoded.keyBytes(), SM9.kemDecapsulate(bob, kem.ciphertextBytes(), 32))) {
                    throw new AssertionError("v2 native KEM round-trip failed");
                }
                byte[] ra = a.publicPoint();
                byte[] rb = b.publicPoint();
                byte[] s1 = b.receive(ra, new byte[0]);
                byte[] s2 = a.receive(rb, s1);
                b.confirm(s2);
                if (!java.util.Arrays.equals(a.keyBytes(), b.keyBytes())) {
                    throw new AssertionError("v2 native key exchange failed");
                }
            }
        }
        if (args.length > 2) {
            if ("fallback".equals(args[2])) {
                Throwable error = backend.loadError();
                if (error == null || !SM9.nativeLoadErrorMessage().contains("Invalid SM9 library exports")
                        || error.getSuppressed().length != 1
                        || !error.getSuppressed()[0].getMessage().contains("FFM C-ABI")) {
                    throw new AssertionError("Missing JNI or FFM diagnostic", error);
                }
                return;
            }
            if ("late".equals(args[2])) {
                try { SM9.generateSignMasterKey(); } catch (SM9Exception expected) { return; }
                throw new AssertionError("missing JNI entry succeeded");
            }
            if (!SM9.nativeLoadErrorMessage().contains(args[2])) throw new AssertionError(SM9.nativeLoadErrorMessage());
        }
    }
}
