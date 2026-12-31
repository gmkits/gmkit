package cn.gmkit.sm9;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * 零外部依赖的 SM3、HMAC-SM3、PBKDF2-HMAC-SM3、SM3-KDF、SM4-ECB/CBC 与 GmSSL 兼容 ASN.1 DER/PEM 编解码工具。
 */
final class SM9PurePrimitives {

    /** OID 1.2.840.113549.1.5.13 (id-PBES2) */
    static final byte[] OID_PBES2 = new byte[]{
        0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x05, 0x0d
    };

    /** OID 1.2.840.113549.1.5.12 (id-PBKDF2) */
    static final byte[] OID_PBKDF2 = new byte[]{
        0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x05, 0x0c
    };

    /** OID 1.2.156.10197.1.401.2 (hmacWithSM3) */
    static final byte[] OID_HMAC_SM3 = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x83, 0x11, 0x02
    };

    /** OID 1.2.156.10197.1.104.2 (sm4-cbc) */
    static final byte[] OID_SM4_CBC = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, 0x68, 0x02
    };

    /** OID 1.2.156.10197.1.302 (sm9) */
    static final byte[] OID_SM9 = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x82, 0x2e
    };

    /** OID 1.2.156.10197.1.302.1 (sm9sign) */
    static final byte[] OID_SM9_SIGN = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x82, 0x2e, 0x01
    };

    /** OID 1.2.156.10197.1.302.3 (sm9encrypt) */
    static final byte[] OID_SM9_ENCRYPT = new byte[]{
        0x2a, (byte) 0x81, 0x1c, (byte) 0xcf, 0x55, 0x01, (byte) 0x82, 0x2e, 0x03
    };

    static final String PEM_SIGN_MASTER_KEY = "ENCRYPTED SM9 SIGN MASTER KEY";
    static final String PEM_SIGN_MASTER_PUBLIC_KEY = "SM9 SIGN MASTER PUBLIC KEY";
    static final String PEM_SIGN_PRIVATE_KEY = "ENCRYPTED SM9 SIGN PRIVATE KEY";
    static final String PEM_ENC_MASTER_KEY = "ENCRYPTED SM9 ENC MASTER KEY";
    static final String PEM_ENC_MASTER_PUBLIC_KEY = "SM9 ENC MASTER PUBLIC KEY";
    static final String PEM_ENC_PRIVATE_KEY = "ENCRYPTED SM9 ENC PRIVATE KEY";

    private static final int PBKDF2_DEFAULT_ITERATIONS = 65536;
    /** PBKDF2 迭代上限（1,000,000 次，防止恶意构造超大迭代参数导致单请求 CPU / 虚拟线程载体阻塞）。 */
    private static final int PBKDF2_MAX_ITERATIONS = 1_000_000;
    /** 对齐 GmSSL SM9_MAX_ENCED_PRIVATE_KEY_INFO_SIZE，限制密文区字节上限。 */
    private static final int MAX_ENCRYPTED_PRIVATE_KEY_INFO_BYTES = 512;
    /** 对齐 GmSSL SM9_MAX_PRIVATE_KEY_SIZE（含主密钥标量或 G2 私钥 + 主公钥的 DER 序列上限）。 */
    private static final int MAX_INNER_PRIVATE_KEY_BYTES = 204;
    /** PEM 文本文件最大允许读取字节数（写入读入前先通过 Files.size 拦截超大文件防 OOM）。 */
    private static final long MAX_PEM_FILE_BYTES = 16384L;

    private static final int[] SM4_FK = new int[]{
        0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc
    };

    private static final byte[] SM4_SBOX = new byte[]{
        (byte) 0xd6, (byte) 0x90, (byte) 0xe9, (byte) 0xfe, (byte) 0xcc, (byte) 0xe1, (byte) 0x3d, (byte) 0xb7,
        (byte) 0x16, (byte) 0xb6, (byte) 0x14, (byte) 0xc2, (byte) 0x28, (byte) 0xfb, (byte) 0x2c, (byte) 0x05,
        (byte) 0x2b, (byte) 0x67, (byte) 0x9a, (byte) 0x76, (byte) 0x2a, (byte) 0xbe, (byte) 0x04, (byte) 0xc3,
        (byte) 0xaa, (byte) 0x44, (byte) 0x13, (byte) 0x26, (byte) 0x49, (byte) 0x86, (byte) 0x06, (byte) 0x99,
        (byte) 0x9c, (byte) 0x42, (byte) 0x50, (byte) 0xf4, (byte) 0x91, (byte) 0xef, (byte) 0x98, (byte) 0x7a,
        (byte) 0x33, (byte) 0x54, (byte) 0x0b, (byte) 0x43, (byte) 0xed, (byte) 0xcf, (byte) 0xac, (byte) 0x62,
        (byte) 0xe4, (byte) 0xb3, (byte) 0x1c, (byte) 0xa9, (byte) 0xc9, (byte) 0x08, (byte) 0xe8, (byte) 0x95,
        (byte) 0x80, (byte) 0xdf, (byte) 0x94, (byte) 0xfa, (byte) 0x75, (byte) 0x8f, (byte) 0x3f, (byte) 0xa6,
        (byte) 0x47, (byte) 0x07, (byte) 0xa7, (byte) 0xfc, (byte) 0xf3, (byte) 0x73, (byte) 0x17, (byte) 0xba,
        (byte) 0x83, (byte) 0x59, (byte) 0x3c, (byte) 0x19, (byte) 0xe6, (byte) 0x85, (byte) 0x4f, (byte) 0xa8,
        (byte) 0x68, (byte) 0x6b, (byte) 0x81, (byte) 0xb2, (byte) 0x71, (byte) 0x64, (byte) 0xda, (byte) 0x8b,
        (byte) 0xf8, (byte) 0xeb, (byte) 0x0f, (byte) 0x4b, (byte) 0x70, (byte) 0x56, (byte) 0x9d, (byte) 0x35,
        (byte) 0x1e, (byte) 0x24, (byte) 0x0e, (byte) 0x5e, (byte) 0x63, (byte) 0x58, (byte) 0xd1, (byte) 0xa2,
        (byte) 0x25, (byte) 0x22, (byte) 0x7c, (byte) 0x3b, (byte) 0x01, (byte) 0x21, (byte) 0x78, (byte) 0x87,
        (byte) 0xd4, (byte) 0x00, (byte) 0x46, (byte) 0x57, (byte) 0x9f, (byte) 0xd3, (byte) 0x27, (byte) 0x52,
        (byte) 0x4c, (byte) 0x36, (byte) 0x02, (byte) 0xe7, (byte) 0xa0, (byte) 0xc4, (byte) 0xc8, (byte) 0x9e,
        (byte) 0xea, (byte) 0xbf, (byte) 0x8a, (byte) 0xd2, (byte) 0x40, (byte) 0xc7, (byte) 0x38, (byte) 0xb5,
        (byte) 0xa3, (byte) 0xf7, (byte) 0xf2, (byte) 0xce, (byte) 0xf9, (byte) 0x61, (byte) 0x15, (byte) 0xa1,
        (byte) 0xe0, (byte) 0xae, (byte) 0x5d, (byte) 0xa4, (byte) 0x9b, (byte) 0x34, (byte) 0x1a, (byte) 0x55,
        (byte) 0xad, (byte) 0x93, (byte) 0x32, (byte) 0x30, (byte) 0xf5, (byte) 0x8c, (byte) 0xb1, (byte) 0xe3,
        (byte) 0x1d, (byte) 0xf6, (byte) 0xe2, (byte) 0x2e, (byte) 0x82, (byte) 0x66, (byte) 0xca, (byte) 0x60,
        (byte) 0xc0, (byte) 0x29, (byte) 0x23, (byte) 0xab, (byte) 0x0d, (byte) 0x53, (byte) 0x4e, (byte) 0x6f,
        (byte) 0xd5, (byte) 0xdb, (byte) 0x37, (byte) 0x45, (byte) 0xde, (byte) 0xfd, (byte) 0x8e, (byte) 0x2f,
        (byte) 0x03, (byte) 0xff, (byte) 0x6a, (byte) 0x72, (byte) 0x6d, (byte) 0x6c, (byte) 0x5b, (byte) 0x51,
        (byte) 0x8d, (byte) 0x1b, (byte) 0xaf, (byte) 0x92, (byte) 0xbb, (byte) 0xdd, (byte) 0xbc, (byte) 0x7f,
        (byte) 0x11, (byte) 0xd9, (byte) 0x5c, (byte) 0x41, (byte) 0x1f, (byte) 0x10, (byte) 0x5a, (byte) 0xd8,
        (byte) 0x0a, (byte) 0xc1, (byte) 0x31, (byte) 0x88, (byte) 0xa5, (byte) 0xcd, (byte) 0x7b, (byte) 0xbd,
        (byte) 0x2d, (byte) 0x74, (byte) 0xd0, (byte) 0x12, (byte) 0xb8, (byte) 0xe5, (byte) 0xb4, (byte) 0xb0,
        (byte) 0x89, (byte) 0x69, (byte) 0x97, (byte) 0x4a, (byte) 0x0c, (byte) 0x96, (byte) 0x77, (byte) 0x7e,
        (byte) 0x65, (byte) 0xb9, (byte) 0xf1, (byte) 0x09, (byte) 0xc5, (byte) 0x6e, (byte) 0xc6, (byte) 0x84,
        (byte) 0x18, (byte) 0xf0, (byte) 0x7d, (byte) 0xec, (byte) 0x3a, (byte) 0xdc, (byte) 0x4d, (byte) 0x20,
        (byte) 0x79, (byte) 0xee, (byte) 0x5f, (byte) 0x3e, (byte) 0xd7, (byte) 0xcb, (byte) 0x39, (byte) 0x48
    };

    private static final int[] SM4_CK = new int[32];

    static {
        for (int i = 0; i < 32; i++) {
            int b0 = ((4 * i) * 7) & 0xff;
            int b1 = ((4 * i + 1) * 7) & 0xff;
            int b2 = ((4 * i + 2) * 7) & 0xff;
            int b3 = ((4 * i + 3) * 7) & 0xff;
            SM4_CK[i] = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
        }
    }

    private SM9PurePrimitives() {
    }

    // -----------------------------------------------------------------
    // SM3 增量杂凑与 HMAC / KDF / PBKDF2
    // -----------------------------------------------------------------

    static final class Sm3State {
        private final int[] v = new int[8];
        private final byte[] buf = new byte[64];
        private final int[] w = new int[68];
        private int bufOff;
        private long byteCount;

        Sm3State() {
            reset();
        }

        Sm3State(Sm3State other) {
            copyFrom(other);
        }

        void copyFrom(Sm3State other) {
            System.arraycopy(other.v, 0, this.v, 0, 8);
            System.arraycopy(other.buf, 0, this.buf, 0, 64);
            this.bufOff = other.bufOff;
            this.byteCount = other.byteCount;
        }

        void reset() {
            v[0] = 0x7380166f;
            v[1] = 0x4914b2b9;
            v[2] = 0x172442d7;
            v[3] = 0xda8a0600;
            v[4] = 0xa96f30bc;
            v[5] = 0x163138aa;
            v[6] = 0xe38dee4d;
            v[7] = 0xb0fb0e4e;
            Arrays.fill(buf, (byte) 0);
            bufOff = 0;
            byteCount = 0L;
        }

        void wipe() {
            Arrays.fill(v, 0);
            Arrays.fill(buf, (byte) 0);
            Arrays.fill(w, 0);
            bufOff = 0;
            byteCount = 0L;
        }

        void update(byte b) {
            buf[bufOff++] = b;
            byteCount++;
            if (bufOff == 64) {
                compress(buf, 0);
                bufOff = 0;
            }
        }

        void update(byte[] in, int off, int len) {
            int pos = off;
            int rem = len;
            while (rem > 0) {
                if (bufOff == 0 && rem >= 64) {
                    compress(in, pos);
                    pos += 64;
                    rem -= 64;
                    byteCount += 64;
                } else {
                    int copy = Math.min(64 - bufOff, rem);
                    System.arraycopy(in, pos, buf, bufOff, copy);
                    bufOff += copy;
                    pos += copy;
                    rem -= copy;
                    byteCount += copy;
                    if (bufOff == 64) {
                        compress(buf, 0);
                        bufOff = 0;
                    }
                }
            }
        }

        byte[] finish() {
            byte[] out = new byte[32];
            finishInto(out, 0);
            return out;
        }

        void finishInto(byte[] out, int outOff) {
            long bitLen = byteCount << 3;
            update((byte) 0x80);
            while (bufOff != 56) {
                update((byte) 0x00);
            }
            for (int i = 7; i >= 0; i--) {
                buf[56 + (7 - i)] = (byte) (bitLen >>> (i * 8));
            }
            compress(buf, 0);
            for (int i = 0; i < 8; i++) {
                putBe32(out, outOff + i * 4, v[i]);
            }
            reset();
        }

        private void compress(byte[] block, int off) {
            for (int i = 0; i < 16; i++) {
                w[i] = getBe32(block, off + i * 4);
            }
            for (int j = 16; j < 68; j++) {
                int x = w[j - 16] ^ w[j - 9] ^ Integer.rotateLeft(w[j - 3], 15);
                w[j] = (x ^ Integer.rotateLeft(x, 15) ^ Integer.rotateLeft(x, 23))
                    ^ Integer.rotateLeft(w[j - 13], 7) ^ w[j - 6];
            }

            int a = v[0], b = v[1], c = v[2], d = v[3];
            int e = v[4], f = v[5], g = v[6], h = v[7];

            for (int j = 0; j < 64; j++) {
                int tj = j < 16 ? 0x79cc4519 : 0x7a879d8a;
                int ss1 = Integer.rotateLeft(
                    Integer.rotateLeft(a, 12) + e + Integer.rotateLeft(tj, j & 31), 7);
                int ss2 = ss1 ^ Integer.rotateLeft(a, 12);
                int ff = j < 16 ? (a ^ b ^ c) : ((a & b) | (a & c) | (b & c));
                int gg = j < 16 ? (e ^ f ^ g) : ((e & f) | ((~e) & g));
                int tt1 = ff + d + ss2 + (w[j] ^ w[j + 4]);
                int tt2 = gg + h + ss1 + w[j];
                d = c;
                c = Integer.rotateLeft(b, 9);
                b = a;
                a = tt1;
                h = g;
                g = Integer.rotateLeft(f, 19);
                f = e;
                e = tt2 ^ Integer.rotateLeft(tt2, 9) ^ Integer.rotateLeft(tt2, 17);
            }

            v[0] ^= a;
            v[1] ^= b;
            v[2] ^= c;
            v[3] ^= d;
            v[4] ^= e;
            v[5] ^= f;
            v[6] ^= g;
            v[7] ^= h;
        }
    }

    static byte[] hmacSm3(byte[] key, int keyOff, int keyLen, byte[] data, int dataOff, int dataLen) {
        byte[] kBlock = new byte[64];
        if (keyLen > 64) {
            Sm3State kh = new Sm3State();
            kh.update(key, keyOff, keyLen);
            byte[] hashed = kh.finish();
            kh.wipe();
            System.arraycopy(hashed, 0, kBlock, 0, 32);
            Arrays.fill(hashed, (byte) 0);
        } else {
            System.arraycopy(key, keyOff, kBlock, 0, keyLen);
        }

        byte[] ipad = new byte[64];
        byte[] opad = new byte[64];
        for (int i = 0; i < 64; i++) {
            ipad[i] = (byte) (kBlock[i] ^ 0x36);
            opad[i] = (byte) (kBlock[i] ^ 0x5c);
        }
        Arrays.fill(kBlock, (byte) 0);

        Sm3State inner = new Sm3State();
        inner.update(ipad, 0, 64);
        inner.update(data, dataOff, dataLen);
        byte[] innerHash = inner.finish();

        Sm3State outer = new Sm3State();
        outer.update(opad, 0, 64);
        outer.update(innerHash, 0, 32);
        byte[] mac = outer.finish();
        inner.wipe();
        outer.wipe();

        Arrays.fill(ipad, (byte) 0);
        Arrays.fill(opad, (byte) 0);
        Arrays.fill(innerHash, (byte) 0);
        return mac;
    }

    static byte[] pbkdf2HmacSm3(byte[] password, byte[] salt, int iterations, int dkLen) {
        byte[] kBlock = new byte[64];
        if (password.length > 64) {
            Sm3State kh = new Sm3State();
            kh.update(password, 0, password.length);
            kh.finishInto(kBlock, 0);
            kh.wipe();
        } else {
            System.arraycopy(password, 0, kBlock, 0, password.length);
        }

        byte[] pad = new byte[64];
        Sm3State ipadBase = new Sm3State();
        for (int i = 0; i < 64; i++) {
            pad[i] = (byte) (kBlock[i] ^ 0x36);
        }
        ipadBase.update(pad, 0, 64);

        Sm3State opadBase = new Sm3State();
        for (int i = 0; i < 64; i++) {
            pad[i] = (byte) (kBlock[i] ^ 0x5c);
        }
        opadBase.update(pad, 0, 64);
        Arrays.fill(kBlock, (byte) 0);
        Arrays.fill(pad, (byte) 0);

        int blocks = (dkLen + 31) / 32;
        byte[] out = new byte[blocks * 32];
        byte[] saltCtr = new byte[salt.length + 4];
        System.arraycopy(salt, 0, saltCtr, 0, salt.length);

        Sm3State work = new Sm3State();
        byte[] u = new byte[32];
        byte[] t = new byte[32];
        try {
            for (int i = 1; i <= blocks; i++) {
                putBe32(saltCtr, salt.length, i);
                work.copyFrom(ipadBase);
                work.update(saltCtr, 0, saltCtr.length);
                work.finishInto(u, 0);
                work.copyFrom(opadBase);
                work.update(u, 0, 32);
                work.finishInto(u, 0);

                System.arraycopy(u, 0, t, 0, 32);
                for (int c = 1; c < iterations; c++) {
                    work.copyFrom(ipadBase);
                    work.update(u, 0, 32);
                    work.finishInto(u, 0);
                    work.copyFrom(opadBase);
                    work.update(u, 0, 32);
                    work.finishInto(u, 0);
                    for (int k = 0; k < 32; k++) {
                        t[k] ^= u[k];
                    }
                }
                System.arraycopy(t, 0, out, (i - 1) * 32, 32);
            }
        } finally {
            ipadBase.wipe();
            opadBase.wipe();
            work.wipe();
            Arrays.fill(u, (byte) 0);
            Arrays.fill(t, (byte) 0);
        }
        if (out.length == dkLen) {
            return out;
        }
        byte[] trimmed = Arrays.copyOf(out, dkLen);
        Arrays.fill(out, (byte) 0);
        return trimmed;
    }

    static byte[] sm3Kdf(byte[] xy, byte[] w, byte[] id, int len) {
        return sm3Kdf(len, xy, w, id);
    }

    static byte[] sm3Kdf(int len, byte[]... parts) {
        byte[] out = new byte[len];
        byte[] ct = new byte[4];
        byte[] digest = new byte[32];
        Sm3State base = new Sm3State();
        Sm3State round = new Sm3State();
        try {
            for (byte[] part : parts) {
                base.update(part, 0, part.length);
            }
            for (int pos = 0, i = 1; pos < len; pos += 32, i++) {
                putBe32(ct, 0, i);
                round.copyFrom(base);
                round.update(ct, 0, 4);
                round.finishInto(digest, 0);
                System.arraycopy(digest, 0, out, pos, Math.min(32, len - pos));
            }
            return out;
        } finally {
            Arrays.fill(digest, (byte) 0);
            base.wipe();
            round.wipe();
        }
    }

    static byte[] sm3(byte[]... parts) {
        Sm3State state = new Sm3State();
        try {
            for (byte[] part : parts) {
                state.update(part, 0, part.length);
            }
            return state.finish();
        } finally {
            state.wipe();
        }
    }

    // -----------------------------------------------------------------
    // SM4-ECB/CBC + PKCS#7（IBE 与加密 PEM 共用）
    // -----------------------------------------------------------------

    private static int sm4Tau(int a) {
        int b0 = SM4_SBOX[(a >>> 24) & 0xff] & 0xff;
        int b1 = SM4_SBOX[(a >>> 16) & 0xff] & 0xff;
        int b2 = SM4_SBOX[(a >>> 8) & 0xff] & 0xff;
        int b3 = SM4_SBOX[a & 0xff] & 0xff;
        return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
    }

    private static int sm4T(int x) {
        int b = sm4Tau(x);
        return b ^ Integer.rotateLeft(b, 2) ^ Integer.rotateLeft(b, 10)
            ^ Integer.rotateLeft(b, 18) ^ Integer.rotateLeft(b, 24);
    }

    private static int sm4TKey(int x) {
        int b = sm4Tau(x);
        return b ^ Integer.rotateLeft(b, 13) ^ Integer.rotateLeft(b, 23);
    }

    private static int[] sm4ExpandKey(byte[] key16, boolean forEncryption) {
        int[] k = new int[36];
        k[0] = getBe32(key16, 0) ^ SM4_FK[0];
        k[1] = getBe32(key16, 4) ^ SM4_FK[1];
        k[2] = getBe32(key16, 8) ^ SM4_FK[2];
        k[3] = getBe32(key16, 12) ^ SM4_FK[3];
        int[] rk = new int[32];
        for (int i = 0; i < 32; i++) {
            k[i + 4] = k[i] ^ sm4TKey(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ SM4_CK[i]);
            rk[i] = k[i + 4];
        }
        Arrays.fill(k, 0);
        if (!forEncryption) {
            for (int i = 0; i < 16; i++) {
                int tmp = rk[i];
                rk[i] = rk[31 - i];
                rk[31 - i] = tmp;
            }
        }
        return rk;
    }

    private static void sm4Block(int[] rk, byte[] in, int inOff, byte[] out, int outOff) {
        int x0 = getBe32(in, inOff);
        int x1 = getBe32(in, inOff + 4);
        int x2 = getBe32(in, inOff + 8);
        int x3 = getBe32(in, inOff + 12);
        for (int i = 0; i < 32; i += 4) {
            x0 ^= sm4T(x1 ^ x2 ^ x3 ^ rk[i]);
            x1 ^= sm4T(x2 ^ x3 ^ x0 ^ rk[i + 1]);
            x2 ^= sm4T(x3 ^ x0 ^ x1 ^ rk[i + 2]);
            x3 ^= sm4T(x0 ^ x1 ^ x2 ^ rk[i + 3]);
        }
        putBe32(out, outOff, x3);
        putBe32(out, outOff + 4, x2);
        putBe32(out, outOff + 8, x1);
        putBe32(out, outOff + 12, x0);
    }

    // iv 为 null 表示 ECB。前置 IV 计入密文，不参与填充。
    static byte[] sm4EncryptPkcs7(byte[] key, byte[] iv, byte[] plain, boolean prefixIv) {
        int pad = 16 - (plain.length % 16);
        int start = prefixIv ? 16 : 0;
        int len = Math.addExact(start, Math.addExact(plain.length, pad));
        byte[] out = new byte[len];
        if (prefixIv) {
            System.arraycopy(iv, 0, out, 0, 16);
        }
        int[] rk = sm4ExpandKey(key, true);
        byte[] block = new byte[16];
        try {
            for (int off = start; off < len; off += 16) {
                int count = Math.min(16, plain.length - (off - start));
                System.arraycopy(plain, off - start, block, 0, count);
                Arrays.fill(block, count, 16, (byte) pad);
                if (iv != null) {
                    for (int i = 0; i < 16; i++) {
                        block[i] ^= off == start ? iv[i] : out[off - 16 + i];
                    }
                }
                sm4Block(rk, block, 0, out, off);
            }
            return out;
        } finally {
            Arrays.fill(rk, 0);
            Arrays.fill(block, (byte) 0);
        }
    }

    static byte[] sm4DecryptPkcs7(byte[] key, byte[] iv, byte[] cipher, int start) {
        if (cipher == null || start < 0 || cipher.length <= start || (cipher.length - start) % 16 != 0) {
            return null;
        }
        byte[] plain = new byte[cipher.length - start];
        int[] rk = sm4ExpandKey(key, false);
        try {
            for (int off = start; off < cipher.length; off += 16) {
                sm4Block(rk, cipher, off, plain, off - start);
                if (iv != null) {
                    for (int i = 0; i < 16; i++) {
                        plain[off - start + i] ^= off == start ? iv[i] : cipher[off - 16 + i];
                    }
                }
            }
            int pad = plain[plain.length - 1] & 0xff;
            int bad = (pad < 1 || pad > 16) ? 1 : 0;
            for (int i = 0; i < 16; i++) {
                int mask = (i - pad) >> 31;
                bad |= mask & ((plain[plain.length - 1 - i] & 0xff) ^ pad);
            }
            return bad == 0 ? Arrays.copyOf(plain, plain.length - pad) : null;
        } finally {
            Arrays.fill(plain, (byte) 0);
            Arrays.fill(rk, 0);
        }
    }

    // -----------------------------------------------------------------
    // 严格 ASN.1 DER 读写与 PKCS#8 PBES2 / PEM 编解码
    // -----------------------------------------------------------------

    private static int derLengthBytes(int len) {
        return len < 128 ? 1 : 1 + (32 - Integer.numberOfLeadingZeros(len) + 7) / 8;
    }

    private static byte[] derAllocate(int tag, int len) {
        int header = 1 + derLengthBytes(len);
        byte[] out = new byte[Math.addExact(header, len)];
        out[0] = (byte) tag;
        if (len < 128) {
            out[1] = (byte) len;
        } else {
            out[1] = (byte) (0x80 | (header - 2));
            for (int i = header - 1; i >= 2; i--) {
                out[i] = (byte) len;
                len >>>= 8;
            }
        }
        return out;
    }

    static byte[] derTlv(int tag, byte[] content) {
        byte[] out = derAllocate(tag, content.length);
        System.arraycopy(content, 0, out, out.length - content.length, content.length);
        return out;
    }

    static byte[] derSeq(byte[]... elements) {
        int total = 0;
        for (byte[] e : elements) {
            total = Math.addExact(total, e.length);
        }
        byte[] seq = derAllocate(0x30, total);
        int pos = seq.length - total;
        for (byte[] e : elements) {
            System.arraycopy(e, 0, seq, pos, e.length);
            pos += e.length;
        }
        return seq;
    }

    static byte[] derOid(byte[] oidBytes) {
        return derTlv(0x06, oidBytes);
    }

    static byte[] derOctetString(byte[] octets) {
        return derTlv(0x04, octets);
    }

    static byte[] derBitOctets(byte[] octets) {
        byte[] body = new byte[Math.addExact(octets.length, 1)];
        body[0] = 0x00;
        System.arraycopy(octets, 0, body, 1, octets.length);
        byte[] res = derTlv(0x03, body);
        Arrays.fill(body, (byte) 0);
        return res;
    }

    static byte[] derSmallInt(int value) {
        if (value >= 0 && value < 128) {
            return new byte[]{0x02, 0x01, (byte) value};
        }
        int v = value;
        byte[] bytes = new byte[4];
        int count = 0;
        while (v > 0) {
            bytes[3 - count] = (byte) (v & 0xff);
            v >>>= 8;
            count++;
        }
        int start = 4 - count;
        boolean padZero = (bytes[start] & 0x80) != 0;
        byte[] content = new byte[count + (padZero ? 1 : 0)];
        System.arraycopy(bytes, start, content, padZero ? 1 : 0, count);
        return derTlv(0x02, content);
    }

    /**
     * 按 GmSSL {@code asn1_integer_to_der} 编码无符号大整数（去前导零，最高位 {@code >= 0x80} 时补 {@code 0x00}）。
     *
     * @param unsignedBigEndian 无符号大端字节序列
     * @return DER INTEGER TLV 字节数组
     */
    static byte[] derUnsignedInteger(byte[] unsignedBigEndian) {
        int start = 0;
        while (start < unsignedBigEndian.length - 1 && unsignedBigEndian[start] == 0) {
            start++;
        }
        int len = unsignedBigEndian.length - start;
        boolean padZero = (unsignedBigEndian[start] & 0x80) != 0;
        byte[] content = new byte[len + (padZero ? 1 : 0)];
        System.arraycopy(unsignedBigEndian, start, content, padZero ? 1 : 0, len);
        byte[] encoded = derTlv(0x02, content);
        Arrays.fill(content, (byte) 0);
        return encoded;
    }

    static final class DerReader {
        private final byte[] buf;
        private int pos;
        private final int end;

        DerReader(byte[] buf, int pos, int end) {
            this.buf = buf;
            this.pos = pos;
            this.end = end;
        }

        boolean isAtEnd() {
            return pos == end;
        }

        int peekTag() {
            return pos < end ? (buf[pos] & 0xff) : -1;
        }

        private int readTagLength(int expectedTag) throws IOException {
            if (pos >= end || (buf[pos] & 0xff) != expectedTag) {
                throw new IOException("Unexpected DER tag");
            }
            pos++;
            if (pos >= end) {
                throw new IOException("Truncated DER length");
            }
            int firstLen = buf[pos++] & 0xff;
            int len;
            if (firstLen < 128) {
                len = firstLen;
            } else {
                int numBytes = firstLen & 0x7f;
                if (numBytes == 0 || numBytes > 4 || numBytes > end - pos) {
                    throw new IOException("Invalid DER length form");
                }
                if ((buf[pos] & 0xff) == 0) {
                    throw new IOException("Non-minimal DER length");
                }
                len = 0;
                for (int i = 0; i < numBytes; i++) {
                    len = (len << 8) | (buf[pos++] & 0xff);
                }
                if (len < 128) {
                    throw new IOException("Non-canonical short DER length");
                }
            }
            if (len < 0 || len > end - pos) {
                throw new IOException("DER value exceeds parent boundary");
            }
            return len;
        }

        private byte[] readTagValue(int expectedTag, int maxLength) throws IOException {
            int len = readTagLength(expectedTag);
            if (len > maxLength) {
                throw new IOException("DER element exceeds allowed length");
            }
            byte[] slice = Arrays.copyOfRange(buf, pos, pos + len);
            pos += len;
            return slice;
        }

        DerReader readSequence() throws IOException {
            // 零拷贝共享底层数组，使外层 finally 擦除明文 DER 时完整覆盖全部子序列视图。
            int len = readTagLength(0x30);
            int start = pos;
            pos += len;
            return new DerReader(buf, start, start + len);
        }

        void readNull() throws IOException {
            int len = readTagLength(0x05);
            if (len != 0) {
                throw new IOException("Invalid DER NULL length");
            }
        }

        byte[] readOid() throws IOException {
            byte[] oid = readTagValue(0x06, 64);
            if (oid.length == 0) {
                throw new IOException("Empty OID");
            }
            return oid;
        }

        byte[] readOctetString() throws IOException {
            return readOctetString(Integer.MAX_VALUE);
        }

        byte[] readOctetString(int maxLength) throws IOException {
            return readTagValue(0x04, maxLength);
        }

        byte[] readBitOctets() throws IOException {
            int len = readTagLength(0x03);
            if (len < 2 || len > 130 || buf[pos] != 0x00) {
                throw new IOException("Invalid BIT STRING unused bits");
            }
            byte[] slice = Arrays.copyOfRange(buf, pos + 1, pos + len);
            pos += len;
            return slice;
        }

        int readSmallInt() throws IOException {
            byte[] raw = readTagValue(0x02, 4);
            if (raw.length == 0 || raw.length > 4 || (raw[0] & 0x80) != 0) {
                throw new IOException("Invalid non-negative DER integer");
            }
            if (raw.length > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0) {
                throw new IOException("Redundant leading zero in DER integer");
            }
            int v = 0;
            for (byte b : raw) {
                v = (v << 8) | (b & 0xff);
            }
            return v;
        }

        byte[] readScalar32() throws IOException {
            byte[] raw = readTagValue(0x02, 33);
            if (raw.length == 0 || (raw[0] & 0x80) != 0) {
                throw new IOException("Negative or empty scalar");
            }
            if (raw.length > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0) {
                throw new IOException("Non-canonical DER scalar");
            }
            int start = (raw.length > 1 && raw[0] == 0x00) ? 1 : 0;
            int sigLen = raw.length - start;
            if (sigLen == 0 || sigLen > 32 || (sigLen == 1 && raw[start] == 0x00)) {
                throw new IOException("Scalar out of 1..32 byte range");
            }
            byte[] out = new byte[32];
            System.arraycopy(raw, start, out, 32 - sigLen, sigLen);
            Arrays.fill(raw, (byte) 0);
            return out;
        }
    }

    static byte[] encryptPkcs8ToDer(
        byte[] algOid,
        byte[] paramOidOrNull,
        byte[] innerPrivateKeyDer,
        byte[] passUtf8,
        SecureRandom random
    ) {
        byte[] algSeq = paramOidOrNull != null
            ? derSeq(derOid(algOid), derOid(paramOidOrNull))
            : derSeq(derOid(algOid));
        byte[] wrappedInner = derOctetString(innerPrivateKeyDer);
        byte[] privateKeyInfo = derSeq(
            derSmallInt(0),
            algSeq,
            wrappedInner);
        Arrays.fill(wrappedInner, (byte) 0);

        byte[] salt = new byte[16];
        byte[] iv = new byte[16];
        random.nextBytes(salt);
        random.nextBytes(iv);
        byte[] key = pbkdf2HmacSm3(passUtf8, salt, PBKDF2_DEFAULT_ITERATIONS, 16);
        try {
            byte[] encryptedData = sm4EncryptPkcs7(key, iv, privateKeyInfo, false);
            byte[] pbkdf2Params = derSeq(
                derOctetString(salt),
                derSmallInt(PBKDF2_DEFAULT_ITERATIONS),
                derSmallInt(16),
                derSeq(derOid(OID_HMAC_SM3)));
            byte[] kdfAlg = derSeq(derOid(OID_PBKDF2), pbkdf2Params);
            byte[] encAlg = derSeq(derOid(OID_SM4_CBC), derOctetString(iv));
            byte[] pbes2Params = derSeq(kdfAlg, encAlg);
            byte[] pbes2Alg = derSeq(derOid(OID_PBES2), pbes2Params);
            return derSeq(pbes2Alg, derOctetString(encryptedData));
        } finally {
            Arrays.fill(privateKeyInfo, (byte) 0);
            Arrays.fill(key, (byte) 0);
        }
    }

    static byte[] decryptPkcs8FromDer(
        byte[] encryptedPkcs8Der,
        byte[] passUtf8,
        byte[] expectedAlgOid,
        byte[] expectedParamOidOrNull
    ) {
        byte[] key = null;
        byte[] plainInfo = null;
        try {
            DerReader top = new DerReader(encryptedPkcs8Der, 0, encryptedPkcs8Der.length);
            DerReader epki = top.readSequence();
            if (!top.isAtEnd()) {
                return null;
            }
            DerReader pbes2Alg = epki.readSequence();
            byte[] encryptedData = epki.readOctetString();
            if (!epki.isAtEnd() || encryptedData.length == 0 || (encryptedData.length % 16) != 0
                || encryptedData.length > MAX_ENCRYPTED_PRIVATE_KEY_INFO_BYTES) {
                return null;
            }

            if (!Arrays.equals(pbes2Alg.readOid(), OID_PBES2)) {
                return null;
            }
            DerReader pbes2Params = pbes2Alg.readSequence();
            if (!pbes2Alg.isAtEnd()) {
                return null;
            }

            DerReader kdfAlg = pbes2Params.readSequence();
            DerReader encAlg = pbes2Params.readSequence();
            if (!pbes2Params.isAtEnd()) {
                return null;
            }

            if (!Arrays.equals(kdfAlg.readOid(), OID_PBKDF2)) {
                return null;
            }
            DerReader pbkdf2Params = kdfAlg.readSequence();
            if (!kdfAlg.isAtEnd()) {
                return null;
            }
            byte[] salt = pbkdf2Params.readOctetString();
            int iter = pbkdf2Params.readSmallInt();
            if (salt.length == 0 || iter <= 0 || iter > PBKDF2_MAX_ITERATIONS) {
                return null;
            }
            if (pbkdf2Params.peekTag() == 0x02) {
                int keyLen = pbkdf2Params.readSmallInt();
                if (keyLen != 16) {
                    return null;
                }
            }
            if (pbkdf2Params.peekTag() == 0x30) {
                DerReader prfSeq = pbkdf2Params.readSequence();
                byte[] prfOid = prfSeq.readOid();
                if (!prfSeq.isAtEnd()) {
                    // 兼容 RFC 8018 标准 AlgorithmIdentifier 显式携带 ASN.1 NULL (05 00) 参数的编码。
                    prfSeq.readNull();
                }
                if (!prfSeq.isAtEnd() || !Arrays.equals(prfOid, OID_HMAC_SM3)) {
                    return null;
                }
            }
            if (!pbkdf2Params.isAtEnd()) {
                return null;
            }

            if (!Arrays.equals(encAlg.readOid(), OID_SM4_CBC)) {
                return null;
            }
            byte[] iv = encAlg.readOctetString();
            if (!encAlg.isAtEnd() || iv.length != 16) {
                return null;
            }

            key = pbkdf2HmacSm3(passUtf8, salt, iter, 16);
            plainInfo = sm4DecryptPkcs7(key, iv, encryptedData, 0);
            if (plainInfo == null) {
                return null;
            }

            DerReader infoOuter = new DerReader(plainInfo, 0, plainInfo.length);
            DerReader pki = infoOuter.readSequence();
            if (!infoOuter.isAtEnd() || pki.readSmallInt() != 0) {
                return null;
            }
            DerReader algSeq = pki.readSequence();
            if (!Arrays.equals(algSeq.readOid(), expectedAlgOid)) {
                return null;
            }
            if (expectedParamOidOrNull != null) {
                if (algSeq.isAtEnd() || !Arrays.equals(algSeq.readOid(), expectedParamOidOrNull)) {
                    return null;
                }
            }
            if (!algSeq.isAtEnd()) {
                return null;
            }
            byte[] innerKey = pki.readOctetString();
            if (!pki.isAtEnd() || innerKey.length == 0 || innerKey.length > MAX_INNER_PRIVATE_KEY_BYTES) {
                Arrays.fill(innerKey, (byte) 0);
                return null;
            }
            return innerKey;
        } catch (IOException | RuntimeException ex) {
            return null;
        } finally {
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
            if (plainInfo != null) {
                Arrays.fill(plainInfo, (byte) 0);
            }
        }
    }

    static Path toCheckedPath(byte[] fileUtf8) {
        if (fileUtf8 == null || fileUtf8.length == 0) {
            return null;
        }
        for (byte b : fileUtf8) {
            if (b == 0) {
                return null;
            }
        }
        try {
            return Paths.get(new String(fileUtf8, StandardCharsets.UTF_8));
        } catch (RuntimeException ex) {
            return null;
        }
    }

    static boolean checkPasswordBytes(byte[] passUtf8) {
        if (passUtf8 == null || passUtf8.length == 0) {
            return false;
        }
        for (byte b : passUtf8) {
            if (b == 0) {
                return false;
            }
        }
        return true;
    }

    static byte[] encodePem(String label, byte[] der) {
        if (der == null) {
            return null;
        }
        String b64 = Base64.getEncoder().encodeToString(der);
        StringBuilder sb = new StringBuilder(b64.length() + 96);
        sb.append("-----BEGIN ").append(label).append("-----\n");
        for (int i = 0; i < b64.length(); i += 64) {
            sb.append(b64, i, Math.min(i + 64, b64.length())).append('\n');
        }
        sb.append("-----END ").append(label).append("-----\n");
        return sb.toString().getBytes(StandardCharsets.US_ASCII);
    }

    static int writePemFile(byte[] fileUtf8, String label, byte[] der, boolean privateWrite) {
        return writePemFile(fileUtf8, encodePem(label, der), privateWrite);
    }

    static int writePemFile(byte[] fileUtf8, byte[] pemBytes, boolean privateWrite) {
        Path path = toCheckedPath(fileUtf8);
        if (path == null || pemBytes == null || pemBytes.length == 0 || pemBytes.length > MAX_PEM_FILE_BYTES) {
            return 0;
        }
        try {
            try {
                if (!Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
                        .isRegularFile()) {
                    return 0;
                }
            } catch (NoSuchFileException absent) {
                // A new destination is allowed. Neither path below follows a final symlink.
            }
            if (privateWrite) {
                writePrivateOwnerOnlyFile(path.toAbsolutePath(), pemBytes);
            } else {
                // Preserve the permissions of existing files, including writable
                // file mounts. New public files use ordinary creation permissions.
                try (FileChannel out = FileChannel.open(path, StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                    out.truncate(0);
                    writeFully(out, pemBytes);
                }
            }
            return 1;
        } catch (IOException | RuntimeException ex) {
            return 0;
        }
    }

    private static void writeFully(FileChannel out, byte[] bytes) throws IOException {
        ByteBuffer buf = ByteBuffer.wrap(bytes);
        while (buf.hasRemaining()) {
            out.write(buf);
        }
        out.force(true);
    }

    // On ACL filesystems, deny access at creation. The new file owner can
    // grant itself access without relying on a user-supplied account name.
    private static final class EmptyAcl implements FileAttribute<List<AclEntry>> {
        @Override public String name() { return "acl:acl"; }
        @Override public List<AclEntry> value() { return Collections.emptyList(); }
    }

    private static void restrictAcl(Path temporary) throws IOException {
        AclFileAttributeView view = Files.getFileAttributeView(
            temporary, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new IOException("Owner-only ACLs unavailable");
        }
        UserPrincipal owner = view.getOwner();
        AclEntry entry = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
            .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build();
        view.setAcl(Collections.singletonList(entry));
        List<AclEntry> acl = view.getAcl();
        if (acl.size() != 1 || acl.get(0).type() != AclEntryType.ALLOW
                || !owner.equals(acl.get(0).principal())) {
            throw new IOException("Failed to restrict private PEM to its owner");
        }
    }

    private static void writePrivateOwnerOnlyFile(Path path, byte[] bytes) throws IOException {
        Path dir = path.getParent();
        boolean posix = Files.getFileStore(dir).supportsFileAttributeView(PosixFileAttributeView.class);
        Set<PosixFilePermission> permissions = EnumSet.of(
            PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);
        FileAttribute<?> initial = posix ? PosixFilePermissions.asFileAttribute(permissions) : new EmptyAcl();
        Path temporary = Files.createTempFile(dir, ".gmkit-", ".tmp", initial);
        boolean moved = false;
        try {
            if (posix) {
                Files.getFileAttributeView(temporary, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                    .setPermissions(permissions);
            } else {
                restrictAcl(temporary);
            }
            try (FileChannel out = FileChannel.open(temporary, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
                writeFully(out, bytes);
            }
            // Never truncate a private destination in place or fall back to
            // writing without owner-only permissions.
            Files.move(temporary, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            moved = true;
        } finally {
            if (!moved) {
                Files.deleteIfExists(temporary);
            }
        }
    }

    static byte[] readPemFile(byte[] fileUtf8) {
        Path path = toCheckedPath(fileUtf8);
        if (path == null || !Files.isRegularFile(path)) {
            return null;
        }
        try {
            if (Files.size(path) > MAX_PEM_FILE_BYTES) {
                return null;
            }
            return Files.readAllBytes(path);
        } catch (IOException | IllegalArgumentException ex) {
            return null;
        }
    }

    static byte[] decodePem(byte[] raw, String label, int maxDerLength) {
        if (raw == null || raw.length == 0 || raw.length > MAX_PEM_FILE_BYTES) {
            return null;
        }
        try {
            for (byte b : raw) {
                int v = b & 0xff;
                if (v != '\r' && v != '\n' && v != '\t' && (v < 0x20 || v > 0x7e)) {
                    return null;
                }
            }
            String text = new String(raw, StandardCharsets.US_ASCII).trim();
            String begin = "-----BEGIN " + label + "-----";
            String end = "-----END " + label + "-----";
            if (!text.startsWith(begin) || !text.endsWith(end)) {
                return null;
            }
            String base64Body = text.substring(begin.length(), text.length() - end.length());
            StringBuilder compactB64 = new StringBuilder(base64Body.length());
            for (int i = 0; i < base64Body.length(); i++) {
                char ch = base64Body.charAt(i);
                if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') {
                    continue;
                }
                if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=') {
                    compactB64.append(ch);
                } else {
                    return null;
                }
            }
            if (compactB64.length() == 0) {
                return null;
            }
            byte[] decoded = Base64.getDecoder().decode(compactB64.toString());
            return decoded.length > 0 && decoded.length <= maxDerLength
                && Base64.getEncoder().encodeToString(decoded).contentEquals(compactB64) ? decoded : null;
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    static int getBe32(byte[] b, int off) {
        return ((b[off] & 0xff) << 24)
            | ((b[off + 1] & 0xff) << 16)
            | ((b[off + 2] & 0xff) << 8)
            | (b[off + 3] & 0xff);
    }

    static void putBe32(byte[] b, int off, int val) {
        b[off] = (byte) (val >>> 24);
        b[off + 1] = (byte) (val >>> 16);
        b[off + 2] = (byte) (val >>> 8);
        b[off + 3] = (byte) val;
    }
}
