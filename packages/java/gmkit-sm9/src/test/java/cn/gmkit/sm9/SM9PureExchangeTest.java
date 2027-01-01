package cn.gmkit.sm9;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.*;

class SM9PureExchangeTest {
    private static final byte[] A = {1};
    private static final byte[] B = {2};
    private static final byte[] EMPTY = new byte[0];
    private static final int COMPRESSED = 1 << 16;
    private static final int RESPONDER = 1 << 17;
    private static final int CONFIRM = 1 << 18;

    private final SM9PureBackend backend = new SM9PureBackend();
    private final long master = backend.encMasterKeyGenerate();
    private final long alice = backend.encMasterKeyExtractKey(master, A);
    private final long bob = backend.encMasterKeyExtractKey(master, B);

    @AfterEach
    void cleanUp() {
        backend.encKeyFree(alice);
        backend.encKeyFree(bob);
        backend.encMasterKeyFree(master);
    }

    private byte[] publicPoint(long handle) {
        return backend.sm9Call(21, handle, 0, EMPTY, EMPTY);
    }

    @Test
    void kemAndExchangeBoundsAndPointForms() {
        for (int len : new int[]{0, 1025, -1}) {
            assertNull(backend.sm9Call(12, master, len, A, EMPTY));
            assertNull(backend.sm9Call(13, alice, len, A, SM9PureMath.P1.toOctets(false)));
            assertEquals(0L, backend.sm9Open(20, alice, len, A, B));
        }
        for (int len : new int[]{1, 1024}) {
            for (int format : new int[]{0, COMPRESSED}) {
                byte[] sealed = backend.sm9Call(12, master, format | len, A, EMPTY);
                int size = format == 0 ? 65 : 33;
                assertEquals(size + len, sealed.length);
                byte[] c = Arrays.copyOf(sealed, size);
                byte[] k = Arrays.copyOfRange(sealed, size, sealed.length);
                assertArrayEquals(k, backend.sm9Call(13, alice, len, A, c));
                byte[] alternate = SM9PureMath.G1Point.fromOctets(c).toOctets(format == 0);
                assertArrayEquals(k, backend.sm9Call(13, alice, len, A, alternate));
                c[0] = 6;
                assertNull(backend.sm9Call(13, alice, len, A, c));
            }
            long a = backend.sm9Open(20, alice, COMPRESSED | len, A, B);
            long b = backend.sm9Open(20, bob, RESPONDER | len, B, A);
            byte[] ra = publicPoint(a);
            byte[] rb = publicPoint(b);
            assertEquals(33, ra.length);
            assertEquals(65, rb.length);
            byte[] ka = backend.sm9Call(22, a, 0, rb, EMPTY);
            assertEquals(len, ka.length);
            assertArrayEquals(ka, backend.sm9Call(22, b, 0, ra, EMPTY));
            assertNull(publicPoint(a));
            assertNull(publicPoint(b));
        }
    }

    @Test
    void confirmationFailureAndInvalidStateRetireSessions() {
        long a = backend.sm9Open(20, alice, CONFIRM | 32, A, B);
        long b = backend.sm9Open(20, bob, RESPONDER | CONFIRM | 32, B, A);
        byte[] rb = publicPoint(b);
        byte[] s1 = backend.sm9Call(22, b, 0, publicPoint(a), EMPTY);
        assertEquals(32, s1.length);
        byte[] damaged = s1.clone();
        damaged[0] ^= 1;
        assertNull(backend.sm9Call(22, a, 0, rb, damaged));
        assertNull(backend.sm9Call(22, a, 0, rb, s1));
        assertNull(backend.sm9Call(23, b, 0, s1, EMPTY));
        assertNull(publicPoint(b));

        for (int op : new int[]{22, 23}) {
            long session = backend.sm9Open(20, alice, CONFIRM | 32, A, B);
            assertNull(backend.sm9Call(op, session, 0, EMPTY, EMPTY));
            assertNull(publicPoint(session));
        }
        long closed = backend.sm9Open(20, alice, 32, A, B);
        backend.sm9Close(closed);
        backend.sm9Close(closed);
        assertNull(publicPoint(closed));
        assertNull(publicPoint(master));
        assertNull(backend.sm9Call(12, alice, 32, A, EMPTY));
        assertEquals(0L, backend.sm9Open(20, master, 32, A, B));
    }

    @Test
    void invalidPublicReadIsRetryableButInvalidReceiveAndConfirmAreTerminal() {
        checkInvalidExchange(backend, alice);
        if (SM9.isAvailable() && SM9.nativeAbiVersion() == 2) {
            SM9Backend nativeBackend = SM9Dispatcher.backend();
            long masterHandle = nativeBackend.encMasterKeyGenerate();
            long key = nativeBackend.encMasterKeyExtractKey(masterHandle, A);
            try {
                checkInvalidExchange(nativeBackend, key);
            } finally {
                nativeBackend.encKeyFree(key);
                nativeBackend.encMasterKeyFree(masterHandle);
            }
        }
    }

    private static void checkInvalidExchange(SM9Backend engine, long key) {
        for (int op : new int[]{22, 23}) {
            for (byte[] invalid : new byte[][]{null, new byte[33]}) {
                long session = engine.sm9Open(20, key, CONFIRM | 32, A, B);
                assertTrue(session > 0);
                try {
                    assertNull(engine.sm9Call(21, session, 1, EMPTY, EMPTY));
                    assertNull(engine.sm9Call(21, session, 0, null, EMPTY));
                    assertEquals(65, engine.sm9Call(21, session, 0, EMPTY, EMPTY).length);
                    assertNull(engine.sm9Call(op, session, 0, EMPTY, invalid));
                    assertNull(engine.sm9Call(21, session, 0, EMPTY, EMPTY));
                } finally {
                    engine.sm9Close(session);
                }
            }
        }
    }

    @Test
    void confirmedKeyReleasedOnlyOnceEvenWithConcurrentFinish() throws Exception {
        long a = backend.sm9Open(20, alice, CONFIRM | 16, A, B);
        long b = backend.sm9Open(20, bob, RESPONDER | CONFIRM | COMPRESSED | 16, B, A);
        backend.encKeyFree(alice);
        backend.encKeyFree(bob);
        byte[] rb = publicPoint(b);
        byte[] s1 = backend.sm9Call(22, b, 0, publicPoint(a), EMPTY);
        assertEquals(32, s1.length);
        byte[] result = backend.sm9Call(22, a, 0, rb, s1);
        assertEquals(48, result.length);
        byte[] s2 = Arrays.copyOfRange(result, 16, 48);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Callable<byte[]> finish = () -> backend.sm9Call(23, b, 0, s2, EMPTY);
            Future<byte[]> first = pool.submit(finish);
            Future<byte[]> second = pool.submit(finish);
            byte[] k1 = first.get();
            byte[] k2 = second.get();
            assertTrue((k1 == null) ^ (k2 == null));
            assertArrayEquals(Arrays.copyOf(result, 16), k1 == null ? k2 : k1);
        } finally {
            pool.shutdownNow();
        }
    }
}
