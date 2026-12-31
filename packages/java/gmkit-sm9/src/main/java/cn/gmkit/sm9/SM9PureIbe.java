package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PurePrimitives.DerReader;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import static cn.gmkit.sm9.SM9PurePrimitives.*;

/** SM9 IBE 线格式和认证策略。CBC 的 IV 约定由双方预先选择，不做试解。 */
final class SM9PureIbe {
    private static final int MAX_PLAIN = 16 * 1024 * 1024;
    private static final int MAX_CIPHER = MAX_PLAIN + 149;

    private static final int XOR = 0;
    private static final int ECB = 1;
    private static final int CBC_ZERO_IV = 2;
    private static final int CBC_PREFIXED_IV = 3;
    private static final int HMAC = 16;
    private static final int DUAL = 32;

    static final SM9PureIbe LEGACY_WRITE = new SM9PureIbe(XOR, HMAC, false, true);
    static final SM9PureIbe LEGACY_READ = new SM9PureIbe(XOR, DUAL, false, true);

    private final int scheme;
    private final int mac;
    final boolean compressed;
    private final boolean legacy;

    private SM9PureIbe(int scheme, int mac, boolean compressed, boolean legacy) {
        this.scheme = scheme;
        this.mac = mac;
        this.compressed = compressed;
        this.legacy = legacy;
    }

    static SM9PureIbe options(int flags, boolean encrypt) {
        int scheme = flags & 3;
        int mac = flags & (HMAC | DUAL);
        if ((flags & ~(3 | HMAC | DUAL | (encrypt ? 256 : 0))) != 0
            || (mac != 0 && scheme != XOR) || mac == (HMAC | DUAL) || (encrypt && mac == DUAL)) {
            return null;
        }
        return new SM9PureIbe(scheme, mac, (flags & 256) != 0, false);
    }

    private int type() {
        return scheme == CBC_PREFIXED_IV ? CBC_ZERO_IV : scheme;
    }

    int keyLength(int dataLen) {
        return scheme == XOR ? dataLen : 16;
    }

    boolean validPlainLength(int len) {
        return len >= 1 && len <= (legacy ? SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE : MAX_PLAIN);
    }

    static final class Ciphertext {
        final byte[] c1;
        final byte[] c2;
        final byte[] c3;

        Ciphertext(byte[] c1, byte[] c2, byte[] c3) {
            this.c1 = c1;
            this.c2 = c2;
            this.c3 = c3;
        }
    }

    Ciphertext parse(byte[] der) throws IOException {
        if (der.length == 0 || der.length > (legacy ? SM9Dispatcher.SM9_MAX_CIPHERTEXT_SIZE : MAX_CIPHER)) {
            return null;
        }
        DerReader top = new DerReader(der, 0, der.length);
        DerReader seq = top.readSequence();
        if (!top.isAtEnd() || seq.readSmallInt() != type()) {
            return null;
        }
        byte[] c1 = seq.readBitOctets();
        if (c1.length != 65 && (legacy || c1.length != 33)) {
            return null;
        }
        byte[] c3 = seq.readOctetString(32);
        if (c3.length != 32) {
            return null;
        }
        int overhead = scheme == XOR ? 0 : scheme == CBC_PREFIXED_IV ? 32 : 16;
        byte[] c2 = seq.readOctetString(legacy ? SM9Dispatcher.SM9_MAX_PLAINTEXT_SIZE : MAX_PLAIN + overhead);
        if (!seq.isAtEnd() || c2.length == 0 || c2.length < overhead || (scheme != XOR && c2.length % 16 != 0)) {
            return null;
        }
        return new Ciphertext(c1, c2, c3);
    }

    byte[] encrypt(byte[] c1, byte[] key, byte[] plain, SecureRandom random) {
        byte[] c2;
        if (scheme == XOR) {
            c2 = xor(key, plain);
        } else {
            byte[] iv = scheme == ECB ? null : new byte[16];
            if (scheme == CBC_PREFIXED_IV) {
                random.nextBytes(iv);
            }
            c2 = sm4EncryptPkcs7(key, iv, plain, scheme == CBC_PREFIXED_IV);
        }
        byte[] c3 = tag(key, c2, mac == HMAC);
        return derSeq(derSmallInt(type()), derBitOctets(c1), derOctetString(c3), derOctetString(c2));
    }

    byte[] decrypt(Ciphertext ct, byte[] key) {
        boolean ok = matches(ct, key, mac == HMAC);
        if (mac == DUAL) {
            // 双读总是计算并比较两种标签。
            ok |= matches(ct, key, true);
        }
        if (!ok) {
            return null;
        }
        if (scheme == XOR) {
            return xor(key, ct.c2);
        }
        boolean prefix = scheme == CBC_PREFIXED_IV;
        byte[] iv = scheme == ECB ? null : prefix ? Arrays.copyOf(ct.c2, 16) : new byte[16];
        byte[] plain = sm4DecryptPkcs7(key, iv, ct.c2, prefix ? 16 : 0);
        // 相同 DER 长度可能同时对应合法与越界明文，必须在认证、去填充后复检。
        if (plain != null && !validPlainLength(plain.length)) {
            Arrays.fill(plain, (byte) 0);
            return null;
        }
        return plain;
    }

    private static byte[] xor(byte[] key, byte[] input) {
        byte[] result = new byte[input.length];
        for (int i = 0; i < input.length; i++) {
            result[i] = (byte) (key[i] ^ input[i]);
        }
        return result;
    }

    private static boolean matches(Ciphertext ct, byte[] key, boolean hmac) {
        byte[] actual = tag(key, ct.c2, hmac);
        boolean result = MessageDigest.isEqual(ct.c3, actual);
        Arrays.fill(actual, (byte) 0);
        return result;
    }

    private static byte[] tag(byte[] key, byte[] c2, boolean hmac) {
        int offset = key.length - 32;
        if (hmac) {
            return hmacSm3(key, offset, 32, c2, 0, c2.length);
        }
        // 标准 SM3(C2 || K2)，前置 IV 也属于 C2。
        Sm3State state = new Sm3State();
        try {
            state.update(c2, 0, c2.length);
            state.update(key, offset, 32);
            return state.finish();
        } finally {
            state.wipe();
        }
    }
}
