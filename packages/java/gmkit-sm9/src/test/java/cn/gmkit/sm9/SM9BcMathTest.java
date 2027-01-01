package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PureMath.Fp12;
import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;
import org.bouncycastle.util.encoders.Hex;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

import static cn.gmkit.sm9.SM9PureMath.P1;
import static cn.gmkit.sm9.SM9PureMath.P2;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class SM9BcMathTest {
    // 迁移前的 GMKit 纯 Java 实现（de5aa76）生成的回归夹具。固定公开输入和
    // 原始输出的 SHA-256，避免把 BC 与调用同一套 BC 运算的适配层互相对照。
    private static final BigInteger A = new BigInteger(
            "2718281828459045235360287471352662497757247093699959574966967627", 16);
    private static final BigInteger B = new BigInteger(
            "3141592653589793238462643383279502884197169399375105820974944592", 16);

    @Test
    void generatorPairingPreservesCoefficientOrder() throws NoSuchAlgorithmException {
        assertEquals(new BigInteger("b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25", 16),
                SM9PureMath.N);
        assertDigest("a536081b695c5d96839f087f94301f2a0f6b345561ac1b90f6e1f40b5075e967", P1.toUncompressedOctets());
        assertDigest("89360359a3ee1f3d53b19703328c01863956e0bfac244bf0c03a8538ed36786c", P2.toUncompressedOctets());
        Fp12 g = SM9PureMath.pairing(P2, P1);
        assertEquals(384, g.toBytes().length);
        assertDigest("59b41e07f712c6066716dde4e4a3e9fa7ae219fea205114ed2ae657a29e1cd8d", g.toBytes());
        assertDigest("c6ef401bc9e52ab239f0eabf5df4dc4cde44e12340c04c9a75d1ebee7cc48d54", g.pow(A).toBytes());
    }

    @Test
    void repeatedPowersOfThePublicPairingPreserveResults() {
        Fp12 g = SM9PureMath.pairing(P2.mul(A), P1);
        for (BigInteger e : new BigInteger[] {B, A, BigInteger.ONE, SM9PureMath.N_MINUS_ONE, B}) {
            assertArrayEquals(g.pow(e).toBytes(), g.powPublicBase(e).toBytes());
        }
    }

    @Test
    void nontrivialMultiplesAndTargetGroupProduct() throws NoSuchAlgorithmException {
        G1Point p = P1.mul(A);
        G2Point q = P2.mul(B);
        assertDigest("837afb6478db1eccf857ab29300127f2a582fda956f68d497f01d985b819b777", p.toUncompressedOctets());
        assertDigest("f4f7ffc68730af505658e08da05de3fc706b1e14c3cb6dbd1d5f8cd67c6983c4", q.toUncompressedOctets());
        Fp12 g = SM9PureMath.pairing(q, p);
        Fp12 power = g.pow(B);
        assertDigest("1129e16916810cbc52fe630f25f6df9d8de670cbe354fc1a8507cb4cb9600176", g.toBytes());
        assertDigest("c44251400adec317ff19810b31a9ec347f0fbb6af6965628d8d0f8d3940385d0", power.toBytes());
        assertDigest("1042d5c651a11eeb41cc819125c90cbc866f392eaedadcf3d95eaad42f178140", g.mul(power).toBytes());
    }

    @ParameterizedTest
    @CsvSource({
        "Alice, 30a4628be4708f7052ba4741237775925a7ca97929c940cfad1240e238e53b19",
        "Bob,   4d2056c6e3e33efa170c10f580e7a741406c216753ef9c67ac5845c777078b85"
    })
    void recipientPairingsUnderTheSameMaster(String identity, String expected) throws NoSuchAlgorithmException {
        byte[] id = identity.getBytes(StandardCharsets.UTF_8);
        byte[] hash = SM9PurePrimitives.sm3Kdf(40, new byte[]{1}, id, new byte[]{3});
        BigInteger h1 = new BigInteger(1, hash).mod(SM9PureMath.N_MINUS_ONE).add(BigInteger.ONE);
        G1Point recipient = P1.mul(h1).add(P1.mul(A));
        assertDigest(expected, SM9PureMath.pairing(P2, recipient).toBytes());
    }

    private static void assertDigest(String expected, byte[] actual) throws NoSuchAlgorithmException {
        assertArrayEquals(Hex.decode(expected), MessageDigest.getInstance("SHA-256").digest(actual));
    }
}
