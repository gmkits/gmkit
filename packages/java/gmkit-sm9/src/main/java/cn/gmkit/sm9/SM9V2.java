package cn.gmkit.sm9;

import java.util.Arrays;

/** Shared validation, encoding and v2 handle dispatch. */
final class SM9V2 {
    static final byte[] EMPTY = new byte[0];

    private SM9V2() {}

    static SM9Backend backend() {
        SM9Dispatcher.requireAvailable();
        SM9Backend backend = SM9Dispatcher.backend();
        if (backend.capabilityLevel() < 2) throw new SM9Exception("SM9 v2 required");
        return backend;
    }

    static byte[] id(String value) {
        return SM9Checks.utf8Bytes(SM9Checks.requireNonBlank(value, "id"));
    }

    static int length(int n) {
        if (n < 1 || n > SM9.MAX_DERIVED_KEY_BYTES) throw new SM9Exception("Invalid SM9 key length");
        return n;
    }

    static void point(byte[] raw) {
        if (SM9PureMath.G1Point.fromOctets(raw) == null) throw new SM9Exception("Invalid G1 point");
    }

    static long open(int op, long handle, int flags, byte[] a, byte[] b) {
        long result = backend().sm9Open(op, handle, flags, a, b);
        if (result == 0) throw new SM9Exception("SM9 key or session creation failed");
        return result;
    }

    static byte[] call(int op, long handle, int flags, byte[] a, byte[] b) {
        byte[] result = backend().sm9Call(op, handle, flags, a, b);
        if (result == null || result.length == 0) throw new SM9Exception("SM9 operation failed");
        return result;
    }

    private static byte[] password(int op, String password) {
        return op == 2 || op == 5 ? EMPTY : SM9Checks.utf8CString(password, "password");
    }

    static long importPem(int op, String password, byte[] pem) {
        SM9Checks.requireNonEmpty(pem, "pem");
        byte[] pass = password(op, password);
        try {
            return open(op, 0, 0, pass, pem);
        } finally {
            Arrays.fill(pass, (byte) 0);
        }
    }

    static byte[] exportPem(int op, long handle, String password, boolean compressed) {
        byte[] pass = password(op, password);
        try {
            return call(op, handle, compressed ? 256 : 0, pass, EMPTY);
        } finally {
            Arrays.fill(pass, (byte) 0);
        }
    }
}
