package cn.gmkit.sm9;

import java.math.BigInteger;
import java.util.Arrays;

/** Shared validation, encoding and v2 handle dispatch. */
final class SM9V2 {
    static final byte[] EMPTY = new byte[0];
    // 与 gmkitsm9.h 中的 v2 call 操作号一致。
    static final int SIGN_KEY_MATCHES_ID = 15;
    static final int ENC_KEY_MATCHES_ID = 16;

    private static final BigInteger G1_P = new BigInteger(
        "b640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457d", 16);
    private static final BigInteger THREE = BigInteger.valueOf(3L);
    private static final BigInteger FIVE = BigInteger.valueOf(5L);
    private static final BigInteger EULER_EXP = G1_P.subtract(BigInteger.ONE).shiftRight(1);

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

    // 仅校验 33/65 字节 G1 裸点包头与长度，把实际曲线开方与解码留给当前激活后端单次完成。
    static void pointShape(byte[] raw) {
        if (raw == null
                || !((raw.length == 33 && (raw[0] == 2 || raw[0] == 3))
                    || (raw.length == 65 && raw[0] == 4))) {
            throw new SM9Exception("Invalid G1 point");
        }
    }

    // 离线 DER 编解码（不经过后端句柄）使用的零第三方依赖 G1 曲线点校验。
    static void point(byte[] raw) {
        pointShape(raw);
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 33));
        if (x.compareTo(G1_P) >= 0) throw new SM9Exception("Invalid G1 point");
        BigInteger rhs = x.modPow(THREE, G1_P).add(FIVE).mod(G1_P);
        if (raw.length == 65) {
            BigInteger y = new BigInteger(1, Arrays.copyOfRange(raw, 33, 65));
            if (y.compareTo(G1_P) >= 0 || !y.multiply(y).mod(G1_P).equals(rhs)) {
                throw new SM9Exception("Invalid G1 point");
            }
            return;
        }
        boolean onCurve = rhs.signum() == 0
            ? raw[0] == 2
            : BigInteger.ONE.equals(rhs.modPow(EULER_EXP, G1_P));
        if (!onCurve) throw new SM9Exception("Invalid G1 point");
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
