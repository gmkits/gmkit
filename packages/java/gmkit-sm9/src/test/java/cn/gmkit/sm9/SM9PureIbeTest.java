package cn.gmkit.sm9;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.util.Arrays;

import static cn.gmkit.sm9.SM9PurePrimitives.*;
import static org.junit.jupiter.api.Assertions.*;

class SM9PureIbeTest {
    private static final int LIMIT = 16 * 1024 * 1024;
    private static final byte[] ID = {3, 4, 5};
    private static final byte[] EMPTY = new byte[0];

    private final SM9PureBackend backend = new SM9PureBackend();
    private final long master = backend.encMasterKeyGenerate();
    private final long user = backend.encMasterKeyExtractKey(master, ID);

    @AfterEach
    void close() {
        backend.encKeyFree(user);
        backend.encMasterKeyFree(master);
    }

    @Test
    void oldWriterStaysLegacyAndOldReaderIsBoundedDual() {
        byte[] plain = new byte[255];
        byte[] legacy = backend.encrypt(master, ID, plain);
        assertEquals(367, legacy.length);
        assertArrayEquals(plain, backend.decrypt(user, ID, legacy));
        assertArrayEquals(plain, backend.sm9Call(11, user, 16, ID, legacy));
        assertArrayEquals(plain, backend.sm9Call(11, user, 32, ID, legacy));
        assertNull(backend.sm9Call(11, user, 0, ID, legacy));
        byte[] standard = backend.sm9Call(10, master, 0, ID, plain);
        assertArrayEquals(plain, backend.decrypt(user, ID, standard));
        assertNull(backend.sm9Call(11, user, 16, ID, standard));
        assertArrayEquals(plain, backend.sm9Call(11, user, 32, ID, standard));
        assertNull(backend.encrypt(master, ID, EMPTY));
        assertNull(backend.encrypt(master, ID, new byte[256]));
        assertNull(backend.decrypt(user, ID, backend.sm9Call(10, master, 256, ID, plain)));
        assertNull(backend.decrypt(user, ID, backend.sm9Call(10, master, 0, ID, new byte[256])));
    }

    @Test
    void allSchemesRejectTamperingAndWrongPolicies() throws Exception {
        byte[] plain = new byte[256];
        Arrays.fill(plain, (byte) 0x23);
        for (int scheme = 0; scheme <= 3; scheme++) {
            assertNull(backend.sm9Call(10, master, scheme, ID, EMPTY));
            assertNull(backend.sm9Call(10, master, scheme | 32, ID, plain));
            if (scheme != 0) {
                assertNull(backend.sm9Call(10, master, scheme | 16, ID, plain));
            }
            byte[] cipher = backend.sm9Call(10, master, scheme | 256, ID, plain);
            SM9PureIbe.Ciphertext ct = SM9PureIbe.options(scheme, false).parse(cipher);
            assertEquals(33, ct.c1.length);
            assertArrayEquals(plain, backend.sm9Call(11, user, scheme, ID, cipher));
            assertNull(backend.sm9Call(11, user, scheme == 0 ? 1 : 0, ID, cipher));
            assertNull(backend.sm9Call(11, user, scheme, new byte[]{0}, cipher));
            assertNull(backend.sm9Call(11, user, scheme, ID, Arrays.copyOf(cipher, cipher.length + 1)));
            // 前置 IV 模式改动的是 IV 首字节，其余模式改动 C2 首字节。
            cipher[cipher.length - ct.c2.length] ^= 1;
            assertNull(backend.sm9Call(11, user, scheme, ID, cipher));
        }
    }

    @Test
    void authenticatedPlaintextBoundary() throws Exception {
        assertNull(backend.sm9Call(10, master, 3, ID, new byte[LIMIT + 1]));
        assertNull(backend.sm9Call(11, user, 3, ID, new byte[LIMIT + 150]));
        byte[] sealed = backend.sm9Call(12, master, 48, ID, EMPTY);
        // 同一个 C1 和 K1/K2，由独立的测试 Provider 生成这两份已认证且 DER 等长的密文。
        for (int n : new int[]{LIMIT, LIMIT + 1}) {
            byte[] der = authenticatedCipher(sealed, n);
            assertEquals(LIMIT + 149, der.length);
            byte[] result = backend.sm9Call(11, user, 3, ID, der);
            System.out.println("SM9CASE padded-" + n + (result == null ? " reject" : " pass"));
            if (n == LIMIT) {
                assertNotNull(result);
                assertArrayEquals(new byte[n], result);
            } else {
                assertNull(result);
            }
        }
    }

    private static byte[] authenticatedCipher(byte[] sealed, int n) throws Exception {
        BouncyCastleProvider bc = new BouncyCastleProvider();
        Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS7Padding", bc);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(sealed, 65, 16, "SM4"), new IvParameterSpec(new byte[16]));
        byte[] c2 = new byte[16 + cipher.getOutputSize(n)];
        assertEquals(c2.length - 16, cipher.doFinal(new byte[n], 0, n, c2, 16));
        MessageDigest sm3 = MessageDigest.getInstance("SM3", bc);
        sm3.update(c2);
        sm3.update(sealed, 81, 32);
        return derSeq(derSmallInt(2), derBitOctets(Arrays.copyOf(sealed, 65)),
            derOctetString(sm3.digest()), derOctetString(c2));
    }
}
