package cn.gmkit.sm9;

import cn.gmkit.sm9.SM9PureMath.G1Point;
import cn.gmkit.sm9.SM9PureMath.G2Point;
import org.bouncycastle.crypto.params.SM9EncMasterPublicKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.sm9.Fp12;
import org.bouncycastle.math.ec.sm9.SM9Curve;
import org.bouncycastle.math.ec.sm9.SM9G2Point;
import org.bouncycastle.math.ec.sm9.SM9Pairing;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

import static cn.gmkit.sm9.SM9PureMath.P1;
import static cn.gmkit.sm9.SM9PureMath.P2;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

class SM9BcMathTest {
    // 公开的项目测试标量，仅用于不同实现之间的结果对照。
    private static final BigInteger A = new BigInteger(
            "2718281828459045235360287471352662497757247093699959574966967627", 16);
    private static final BigInteger B = new BigInteger(
            "3141592653589793238462643383279502884197169399375105820974944592", 16);

    @Test
    void generatorsMatchBc() {
        assertEquals(SM9Curve.N, SM9PureMath.N);
        assertPairing(P1, P2, SM9Curve.P1, SM9Curve.P2, A);
    }

    @Test
    void nontrivialMultiplesMatchBc() {
        assertPairing(P1.mul(A), P2.mul(B),
                SM9Curve.multiplyPublic(SM9Curve.P1, A), SM9Curve.P2.multiply(B), B);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Alice", "Bob"})
    void recipientPointsMatchBcUnderTheSameMaster(String identity) {
        byte[] id = identity.getBytes(StandardCharsets.UTF_8);
        byte hid = 0x03;
        G1Point master = P1.mul(A);
        SM9EncMasterPublicKeyParameters bcMaster =
                SM9EncMasterPublicKeyParameters.fromEncoded(master.toUncompressedOctets());

        // H1(ID || hid) 使用 SM3 扩展的前 40 字节。BC 从同一主公钥和 ID 独立计算接收者点。
        byte[] hash = SM9PurePrimitives.sm3Kdf(40, new byte[]{1}, id, new byte[]{hid});
        BigInteger h1 = new BigInteger(1, hash).mod(SM9PureMath.N_MINUS_ONE).add(BigInteger.ONE);
        assertPairing(P1.mul(h1).add(master), P2, bcMaster.recipientPoint(id, hid), SM9Curve.P2, B);
    }

    private static void assertPairing(G1Point p, G2Point q, ECPoint bcP, SM9G2Point bcQ, BigInteger exponent) {
        assertArrayEquals(bcP.getEncoded(false), p.toUncompressedOctets(), "G1");
        assertArrayEquals(bcQ.getEncoded(), q.toUncompressedOctets(), "G2");

        SM9PureMath.Fp12 g = SM9PureMath.pairing(q, p);
        Fp12 bcG = SM9Pairing.pairing(bcP, bcQ);
        byte[] encoded = g.toBytes();
        assertEquals(384, encoded.length);
        assertArrayEquals(SM9Pairing.toBytes(bcG), encoded, "GT");

        byte[] power = g.pow(exponent).toBytes();
        assertArrayEquals(SM9Pairing.toBytes(bcG.powSecure(exponent)), power, "GT powSecure");
        assertArrayEquals(SM9Pairing.toBytes(bcG.pow(exponent)), power, "GT pow");
    }
}
