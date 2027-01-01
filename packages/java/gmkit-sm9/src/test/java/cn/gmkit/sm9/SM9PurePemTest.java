package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class SM9PurePemTest {
    private static final byte[] PASS = "口令 pass".getBytes(StandardCharsets.UTF_8);
    private static final byte[] EMPTY = new byte[0];
    private static final byte[] ID = {1, 2, 3};

    @Test
    void sixMemoryFormatsAndCompressedPublicKeys() {
        SM9PureBackend backend = new SM9PureBackend();
        long sign = backend.signMasterKeyGenerate();
        long enc = backend.encMasterKeyGenerate();
        long[] keys = {0L, sign, sign, backend.signMasterKeyExtractKey(sign, ID),
            enc, enc, backend.encMasterKeyExtractKey(enc, ID)};
        long[] imported = new long[7];
        try {
            for (int op = 1; op <= 6; op++) {
                boolean pub = op == 2 || op == 5;
                byte[] pass = pub ? EMPTY : PASS;
                int flags = pub ? 256 : 0;
                byte[] pem = backend.sm9Call(op, keys[op], flags, pass, EMPTY);
                assertNotNull(pem);
                imported[op] = backend.sm9Open(op, 0L, 0, pass, pem);
                assertNotEquals(0L, imported[op]);
                assertEquals(0L, backend.sm9Open(op, 0L, 0, ID, pem));
                byte[] extra = Arrays.copyOf(pem, pem.length + 1);
                extra[pem.length] = 'x';
                assertEquals(0L, backend.sm9Open(op, 0L, 0, pass, extra));
                if (pub) {
                    assertArrayEquals(pem, backend.sm9Call(op, imported[op], flags, EMPTY, EMPTY));
                    assertTrue(pem.length < backend.sm9Call(op, imported[op], 0, EMPTY, EMPTY).length);
                    assertNull(backend.sm9Call(op - 1, imported[op], 0, PASS, EMPTY));
                } else {
                    assertNull(backend.sm9Call(op, keys[op], 256, pass, EMPTY));
                }
            }
            long ctx = backend.signCtxNew();
            backend.signInit(ctx);
            byte[] signature = backend.signFinish(ctx, imported[3]);
            backend.verifyInit(ctx);
            assertEquals(1, backend.verifyFinish(ctx, signature, imported[2], ID));
            backend.signCtxFree(ctx);
            byte[] cipher = backend.sm9Call(10, imported[5], 0, ID, ID);
            assertArrayEquals(ID, backend.sm9Call(11, imported[6], 0, ID, cipher));
        } finally {
            for (long[] group : new long[][]{keys, imported}) {
                backend.signMasterKeyFree(group[1]);
                backend.signMasterKeyFree(group[2]);
                backend.signKeyFree(group[3]);
                backend.encMasterKeyFree(group[4]);
                backend.encMasterKeyFree(group[5]);
                backend.encKeyFree(group[6]);
            }
        }
    }
}
