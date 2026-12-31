package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PureMath.Fp2;
import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;
import cn.gmkit.sm9.SM9PurePrimitives.DerReader;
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
            assertTrue(b.neg().equalsAffine(G2Point.fromOctets(qb)));
        }
        Fp2 imaginary = new Fp2(ZERO, THREE);
        assertTrue(imaginary.sqr().sqrt().sqr().equ(imaginary.sqr()));
        assertTrue(Fp2.ZERO_FP2.sqrt().isZero());
    }

    @Test
    void pointChecksRejectBadPrefixOutOfFieldAndNonSubgroup() {
        for (int prefix : new int[]{0, 1, 4, 6, 7, 255}) {
            byte[] a = P1.toOctets(true);
            byte[] b = P2.toOctets(true);
            a[0] = b[0] = (byte) prefix;
            assertNull(G1Point.fromOctets(a));
            assertNull(G2Point.fromOctets(b));
        }
        byte[] a = P1.toOctets(true);
        byte[] b = P2.toOctets(true);
        System.arraycopy(toBytes32(P), 0, a, 1, 32);
        System.arraycopy(toBytes32(P), 0, b, 33, 32);
        assertNull(G1Point.fromOctets(a));
        assertNull(G2Point.fromOctets(b));
        // 从扭曲线上选一个常量 X，验证压缩和未压缩输入均执行子群检查。
        Fp2 x = new Fp2(ONE, ZERO);
        Fp2 y = x.sqr().mul(x).add(Fp2.FIVE_U).sqrt();
        assertNotNull(y);
        G2Point outside = new G2Point(x, y, Fp2.ONE);
        assertTrue(outside.isOnCurve());
        assertFalse(outside.mul(N).isInfinity());
        assertNull(G2Point.fromOctets(outside.toOctets(false)));
        assertNull(G2Point.fromOctets(outside.toOctets(true)));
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
