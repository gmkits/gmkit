package cn.gmkit.sm9;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** Package-level runner for the extended backend contract, including cross-process KEX. */
public final class ParityPeer {
    private static final byte[] EMPTY = new byte[0];
    private static final byte[] ALICE = bytes("Alice"), BOB = bytes("Bob"), MSG = bytes("gmkit-sm9");
    private static final List<String> MODES = Arrays.asList("xor", "ecb", "cbc-zero", "cbc-prefix");
    private static final SM9Backend engine = SM9Dispatcher.backend();
    private static Path dir;
    private static long master, bob, alice;

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static byte[] read(String file) throws IOException { return Files.readAllBytes(dir.resolve(file)); }
    private static void save(String file, byte[] data) throws IOException { Files.write(dir.resolve(file), data); }
    private static void check(boolean value) { if (!value) throw new AssertionError("SM9 parity mismatch"); }
    private static void same(byte[] a, byte[] b) { check(a != null && Arrays.equals(a, b)); }

    private static byte[] call(int op, long h, int flags, byte[] a, byte[] b) {
        byte[] result = engine.sm9Call(op, h, flags, a, b);
        check(result != null && result.length > 0);
        return result;
    }

    private static byte[] unhex(String raw) {
        check(raw != null && raw.length() % 2 == 0);
        byte[] data = new byte[raw.length() / 2];
        for (int i = 0; i < data.length; i++) data[i] = (byte) Integer.parseInt(raw.substring(i*2, i*2+2), 16);
        return data;
    }

    private static void send(PrintWriter out, byte[] data) {
        StringBuilder buf = new StringBuilder();
        for (byte b : data) buf.append(String.format(Locale.ROOT, "%02x", b & 255));
        out.println(buf);
    }

    private static void exchange(String cli, boolean initiate) throws Exception {
        Process rust = new ProcessBuilder(cli, dir.toString(), initiate ? "kex-responder" : "kex-initiator")
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        long h = engine.sm9Open(20, initiate ? alice : bob, 32 | 262144 | (initiate ? 0 : 131072),
            initiate ? ALICE : BOB, initiate ? BOB : ALICE);
        try (BufferedReader in = new BufferedReader(new InputStreamReader(rust.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(rust.getOutputStream(), true)) {
            send(out, call(21, h, 0, EMPTY, EMPTY));
            byte[] point = unhex(in.readLine());
            byte[] key;
            if (initiate) {
                byte[] reply = call(22, h, 0, point, unhex(in.readLine()));
                key = Arrays.copyOf(reply, 32);
                send(out, Arrays.copyOfRange(reply, 32, reply.length));
            } else {
                send(out, call(22, h, 0, point, EMPTY));
                key = call(23, h, 0, unhex(in.readLine()), EMPTY);
            }
            same(key, unhex(in.readLine()));
            check(rust.waitFor(20, TimeUnit.SECONDS) && rust.exitValue() == 0);
        } finally {
            engine.sm9Close(h);
            rust.destroyForcibly();
        }
    }

    private static boolean exercise(String id, String value) throws IOException {
        if ("kem-blob".equals(id)) {
            byte[] raw = unhex(value);
            check(SM9PureMath.G1Point.fromOctets(raw) != null);
            byte[] blob = SM9PurePrimitives.derBitOctets(raw);
            same(blob, read("blob.der"));
            same(SM9PurePrimitives.derSeq(SM9PurePrimitives.derOctetString(read("local.key")), blob), read("package.der"));
            return true;
        }
        if (id.startsWith("kem-reject-")) return engine.sm9Call(13, bob, 32, BOB, unhex(value)) != null;
        if (id.startsWith("kem-")) {
            int n = Integer.parseInt(value);
            byte[] out = engine.sm9Call(12, master, n | 65536, BOB, EMPTY);
            if (out == null) return false;
            same(Arrays.copyOfRange(out, 33, out.length), call(13, bob, n, BOB, Arrays.copyOf(out, 33)));
            return true;
        }
        if (id.startsWith("kex-")) {
            int n = Integer.parseInt(value);
            long a = engine.sm9Open(20, alice, n, ALICE, BOB);
            long b = engine.sm9Open(20, bob, n | 131072, BOB, ALICE);
            try {
                if (a == 0 || b == 0) { check(a == b); return false; }
                byte[] ra = call(21, a, 0, EMPTY, EMPTY);
                byte[] rb = call(21, b, 0, EMPTY, EMPTY);
                byte[] key = call(22, a, 0, rb, EMPTY);
                check(key.length == n);
                same(key, call(22, b, 0, ra, EMPTY));
                return true;
            } finally {
                engine.sm9Close(a);
                engine.sm9Close(b);
            }
        }
        if ("der-too-large".equals(id)) return engine.sm9Call(11, bob, 0, BOB, new byte[Integer.parseInt(value)]) != null;
        int mode = MODES.indexOf(id.substring(id.indexOf('-') + 1));
        check(mode >= 0);
        byte[] message = unhex(value);
        byte[] cipher = call(10, master, mode, BOB, message);
        if (id.startsWith("tamper-")) cipher[cipher.length - 1] ^= 1;
        byte[] plain = engine.sm9Call(11, bob, mode, BOB, cipher);
        if (plain == null) return false;
        same(message, plain);
        return true;
    }

    private static void interop(boolean produce) throws Exception {
        for (int i = 0; i < MODES.size(); i++) {
            String path = MODES.get(i) + ".der";
            if (produce) save(path, call(10, master, i, BOB, MSG));
            else same(MSG, call(11, bob, i, BOB, read(path)));
        }
        if (produce) {
            byte[] result = call(12, master, 32, BOB, EMPTY);
            save("kem.raw", Arrays.copyOf(result, 65));
            save("kem.key", Arrays.copyOfRange(result, 65, result.length));
            save("compressed.der", call(10, master, 256, BOB, MSG));
            save("extended.der", call(10, master, 0, BOB, new byte[256]));
        } else {
            same(read("kem.key"), call(13, bob, 32, BOB, read("kem.raw")));
        }
    }

    public static void main(String[] args) throws Exception {
        dir = Paths.get(args[0]);
        check(engine.isAvailable() && engine.version().contains(args[2]));
        master = engine.sm9Open(4, 0, 0, bytes("test-pass"), read("enc-master.pem"));
        bob = engine.sm9Open(6, 0, 0, bytes("test-pass"), read("enc-user.pem"));
        alice = engine.encMasterKeyExtractKey(master, ALICE);
        check(master != 0 && alice != 0 && bob != 0);
        try {
            if ("cases".equals(args[1])) {
                for (String line : Files.readAllLines(dir.resolve("cases.txt"), StandardCharsets.US_ASCII)) {
                    String[] fields = line.split(" ");
                    System.out.println(fields[0] + (exercise(fields[0], fields[1]) ? " pass " : " reject ") + fields[1]);
                }
                exchange(System.getProperty("sm9.cli"), true);
                exchange(System.getProperty("sm9.cli"), false);
            } else {
                interop("produce".equals(args[1]));
            }
        } finally {
            engine.encKeyFree(alice);
            engine.encKeyFree(bob);
            engine.encMasterKeyFree(master);
        }
    }
}
