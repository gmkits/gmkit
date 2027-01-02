package cn.gmkit.sm9;

import org.junit.jupiter.api.Test;

import java.security.ProviderException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.function.BiConsumer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SM9PureRandomTest {
    private static final int DRAW_LIMIT = 128;

    private static final class TestRandom extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final BiConsumer<Integer, byte[]> draw;
        private int draws;
        private byte[] buffer;

        TestRandom(BiConsumer<Integer, byte[]> draw) {
            this.draw = draw;
        }

        @Override
        public void nextBytes(byte[] bytes) {
            // Fail the test immediately if a regression would otherwise loop indefinitely.
            assertTrue(++draws <= DRAW_LIMIT);
            assertArrayEquals(new byte[32], bytes);
            buffer = bytes;
            draw.accept(draws, bytes);
        }

        SM9PureBackend backend() {
            return new SM9PureBackend(this, SM9PurePrimitives::sm3Kdf);
        }
    }

    @Test
    void rejectsStuckZeroAndOutOfRangeSources() {
        for (byte value : new byte[]{0, (byte) 0xff}) {
            TestRandom random = new TestRandom((attempt, bytes) -> Arrays.fill(bytes, value));
            assertThrows(SM9Exception.class, random.backend()::signMasterKeyGenerate);
            assertEquals(DRAW_LIMIT, random.draws);
            assertArrayEquals(new byte[32], random.buffer);
        }
    }

    @Test
    void acceptsTheLastValidDrawAndWipesScratchBytes() {
        TestRandom random = new TestRandom((attempt, bytes) -> {
            if (attempt == DRAW_LIMIT) {
                bytes[31] = 1;
            } else {
                Arrays.fill(bytes, (byte) 0xff);
            }
        });
        SM9PureBackend backend = random.backend();
        long master = backend.encMasterKeyGenerate();
        try {
            assertTrue(master > 0);
            assertEquals(DRAW_LIMIT, random.draws);
            assertArrayEquals(new byte[32], random.buffer);
        } finally {
            backend.encMasterKeyFree(master);
        }
    }

    @Test
    void failsWithoutRetryAndWipesPartialProviderOutput() {
        ProviderException failure = new ProviderException("test random source unavailable");
        TestRandom random = new TestRandom((attempt, bytes) -> {
            bytes[0] = 1;
            throw failure;
        });
        SM9Exception error = assertThrows(SM9Exception.class, random.backend()::encMasterKeyGenerate);
        assertSame(failure, error.getCause());
        assertEquals(1, random.draws);
        assertArrayEquals(new byte[32], random.buffer);
    }
}
