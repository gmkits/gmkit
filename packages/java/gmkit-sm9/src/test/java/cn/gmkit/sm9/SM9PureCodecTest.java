package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;
import cn.gmkit.sm9.SM9PurePrimitives.DerReader;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.math.BigInteger;
import java.util.Arrays;

import static cn.gmkit.sm9.SM9PureMath.*;
import static cn.gmkit.sm9.SM9PurePrimitives.*;
import static org.junit.jupiter.api.Assertions.*;

class SM9PureCodecTest {

    @Test
    void canonicalPointsUseLowCoefficientAndHighFirstWireOrder() {
        for (int i = 1; i <= 5; i++) {
            G1Point a = P1.mul(BigInteger.valueOf(i));
            G2Point b = P2.mul(BigInteger.valueOf(i));
            byte[] qa = a.toOctets(true);
            byte[] qb = b.toOctets(true);
            assertEquals(2 + (a.toUncompressedOctets()[64] & 1), qa[0]);
            assertEquals(2 + (b.toUncompressedOctets()[128] & 1), qb[0]);
            assertArrayEquals(Arrays.copyOfRange(a.toUncompressedOctets(), 1, 33), Arrays.copyOfRange(qa, 1, 33));
            assertArrayEquals(Arrays.copyOfRange(b.toUncompressedOctets(), 1, 65), Arrays.copyOfRange(qb, 1, 65));
            assertTrue(a.equalsAffine(G1Point.fromOctets(qa)));
            assertTrue(b.equalsAffine(G2Point.fromOctets(qb)));
            assertTrue(b.equalsAffine(G2Point.fromOctets(b.toOctets(false))));
            qb[0] ^= 1;
            assertTrue(b.addFull(G2Point.fromOctets(qb)).isInfinity());
        }
    }

    @Test
    void pointChecksRejectBadPrefixInfinityAndOutOfFieldCoordinates() {
        for (int prefix : new int[]{0, 1, 4, 6, 7, 255}) {
            byte[] a = P1.toOctets(true);
            byte[] b = P2.toOctets(true);
            a[0] = b[0] = (byte) prefix;
            assertNull(G1Point.fromOctets(a));
            assertNull(G2Point.fromOctets(b));
        }
        assertNull(G1Point.fromOctets(new byte[]{0}));
        assertNull(G2Point.fromOctets(new byte[]{0}));
        for (int prefix : new int[]{0, 2, 3, 6, 7}) {
            byte[] a = P1.toOctets(false);
            byte[] b = P2.toOctets(false);
            a[0] = b[0] = (byte) prefix;
            assertNull(G1Point.fromOctets(a));
            assertNull(G2Point.fromOctets(b));
        }
        for (boolean compressed : new boolean[]{true, false}) {
            byte[] a = P1.toOctets(compressed);
            byte[] b = P2.toOctets(compressed);
            for (int offset = 1; offset < a.length; offset += 32) {
                byte[] invalid = a.clone();
                System.arraycopy(toBytes32(P), 0, invalid, offset, 32);
                assertNull(G1Point.fromOctets(invalid));
            }
            for (int offset = 1; offset < b.length; offset += 32) {
                byte[] invalid = b.clone();
                System.arraycopy(toBytes32(P), 0, invalid, offset, 32);
                assertNull(G2Point.fromOctets(invalid));
            }
        }
    }

    @Test
    void bothG2EncodingsRejectTwistPointOutsideSubgroup() {
        // de5aa76 的独立 Java 算术验证此点满足扭曲线方程，且 [N]Q 不为无穷远点。
        // X = 1 + 0u，Y 常数项为奇数。BC 的 SM9G2Point.decode 会检查子群。
        byte[] outside = Hex.decode("04"
                + "0000000000000000000000000000000000000000000000000000000000000000"
                + "0000000000000000000000000000000000000000000000000000000000000001"
                + "b1ec164179d17a21f3fa072f8ef21ab98330967c0674d02327fe4cbdc3e7069c"
                + "3c97146ee990b7cd316331e47b6d26b1c99ddb80198c9a5cc12524331fdfbf4d");
        assertNull(G2Point.fromOctets(outside));
        byte[] compressed = Arrays.copyOf(outside, 65);
        compressed[0] = 3;
        assertNull(G2Point.fromOctets(compressed));
    }

    @Test
    void verifyAcceptsCompressedSignaturesAndRejectsNonCanonicalForms() throws IOException {
        SM9PureBackend backend = new SM9PureBackend();
        byte[] id = {1, 2};
        long master = backend.signMasterKeyGenerate();
        long key = backend.signMasterKeyExtractKey(master, id);
        long ctx = backend.signCtxNew();
        try {
            backend.signInit(ctx);
            backend.signUpdate(ctx, id, 0, 2);
            byte[] sig = backend.signFinish(ctx, key);
            DerReader seq = new DerReader(sig, 0, sig.length).readSequence();
            byte[] h = derOctetString(seq.readOctetString());
            byte[] s = G1Point.fromOctets(seq.readBitOctets()).toOctets(true);
            byte[] compact = derSeq(h, derBitOctets(s));
            assertEquals(72, compact.length);
            backend.verifyInit(ctx);
            backend.verifyUpdate(ctx, id, 0, 2);
            assertEquals(1, backend.verifyFinish(ctx, sig, master, id));
            assertEquals(1, backend.verifyFinish(ctx, compact, master, id));
            assertEquals(0, backend.verifyFinish(ctx, Arrays.copyOf(compact, 73), master, id));
            compact[38] = 1;
            assertEquals(0, backend.verifyFinish(ctx, compact, master, id));
            s[0] = 6;
            assertEquals(0, backend.verifyFinish(ctx, derSeq(h, derBitOctets(s)), master, id));
        } finally {
            backend.signCtxFree(ctx);
            backend.signKeyFree(key);
            backend.signMasterKeyFree(master);
        }
    }

    @Test
    void canonicalLengthTransitionsAndMalformedDer() throws IOException {
        for (int n : new int[]{127, 128, 255, 256, 65535, 65536, 16777215, 16777216}) {
            byte[] octets = derOctetString(new byte[n]);
            int width = n < 128 ? 0 : n < 256 ? 1 : n < 65536 ? 2 : n < 16777216 ? 3 : 4;
            assertEquals(n + width + 2, octets.length);
            assertEquals(width == 0 ? n : 128 + width, octets[1] & 255);
            assertEquals(n, new DerReader(octets, 0, octets.length).readOctetString().length);
            System.out.println("SM9CASE der-inner-" + n + " pass");
        }
        int[] boundaries = {20, 21, 147, 148, 65426, 65427, 16777105, 16777106};
        for (int i = 0; i < boundaries.length; i++) {
            int n = boundaries[i];
            byte[] der = derSeq(derSmallInt(0), derBitOctets(P1.toUncompressedOctets()),
                derOctetString(new byte[32]), derOctetString(new byte[n]));
            int width = (i + 1) / 2;
            assertEquals(width == 0 ? 127 : 128 + width, der[1] & 255);
            assertEquals(n, SM9PureIbe.options(0, false).parse(der).c2.length);
            System.out.println("SM9CASE der-outer-" + n + " pass");
        }
        for (byte[] raw : new byte[][]{
            {4, (byte) 0x80}, {4, (byte) 0x81, 1, 0}, {4, (byte) 0x82, 0, (byte) 128},
            {4, (byte) 0x83, 1, 2}, {4, (byte) 0x84, 127, -1, -1, -1}, {4, (byte) 0x84, -1, -1, -1, -1},
            {4, (byte) 0x85, 1, 0, 0, 0, 0}}) {
            assertThrows(IOException.class, () -> new DerReader(raw, 0, raw.length).readOctetString());
        }
    }
}
