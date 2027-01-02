package cn.gmkit.sm9;

import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.sm9.SM9Curve;
import org.bouncycastle.math.ec.sm9.SM9G2Point;
import org.bouncycastle.math.ec.sm9.SM9Pairing;
import org.bouncycastle.util.BigIntegers;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * 纯 Java 后端的 SM9 数学适配层。群点和目标群元素在运算期间直接持有 BC 对象。
 * BC 1.87 的 SM9 点接口只读写未压缩点，GMKit 在编码边界处理压缩格式。
 */
final class SM9PureMath {
    static final BigInteger ONE = BigInteger.ONE;
    static final BigInteger P = SM9Curve.G1.getField().getCharacteristic();
    static final BigInteger N = SM9Curve.N;
    static final BigInteger N_MINUS_ONE = N.subtract(ONE);
    static final G1Point P1 = new G1Point(SM9Curve.P1);
    static final G2Point P2 = new G2Point(SM9Curve.P2);

    private static final BigInteger THREE = BigInteger.valueOf(3);
    private static final BigInteger FIVE = BigInteger.valueOf(5);
    private static final BigInteger ATKIN_EXPONENT = P.subtract(FIVE).shiftRight(3);

    private SM9PureMath() {
    }

    static byte[] toBytes32(BigInteger x) {
        return BigIntegers.asUnsignedByteArray(32, x);
    }

    static final class G1Point {
        private final ECPoint point;

        private G1Point(ECPoint point) {
            this.point = point;
        }

        boolean isInfinity() {
            return point.isInfinity();
        }

        boolean equalsAffine(G1Point other) {
            return other != null && point.equals(other.point);
        }

        G1Point add(G1Point other) {
            return new G1Point(point.add(other.point));
        }

        G1Point mul(BigInteger scalar) {
            return new G1Point(SM9Curve.multiplySecure(point, scalar));
        }

        byte[] toUncompressedOctets() {
            if (point.isInfinity()) {
                throw new IllegalStateException("G1 point at infinity has no uncompressed encoding");
            }
            return point.getEncoded(false);
        }

        byte[] toOctets(boolean compressed) {
            byte[] encoded = toUncompressedOctets();
            return compressed ? compress(encoded) : encoded;
        }

        // KEM、IBE、KEX 统一转录 X || Y，不含点格式字节。
        byte[] xyBytes() {
            return SM9Curve.g1ToBytes(point);
        }

        static G1Point fromOctets(byte[] octets) {
            if (octets == null) {
                return null;
            }
            try {
                // g1FromUncompressed 也接受表示无穷远点的 00，协议入口只允许 04 || X || Y。
                if (octets.length == 65 && octets[0] == 4) {
                    return new G1Point(SM9Curve.g1FromUncompressed(octets));
                }
                if (octets.length != 33 || (octets[0] != 2 && octets[0] != 3)) {
                    return null;
                }
                BigInteger x = BigIntegers.fromUnsignedByteArray(octets, 1, 32);
                if (x.compareTo(P) >= 0) {
                    return null;
                }
                BigInteger y = sqrt(x.pow(3).add(FIVE).mod(P));
                if (y == null) {
                    return null;
                }
                boolean odd = octets[0] == 3;
                if (y.testBit(0) != odd) {
                    y = y.negate().mod(P);
                }
                return y.testBit(0) == odd ? new G1Point(SM9Curve.G1.validatePoint(x, y)) : null;
            } catch (IllegalArgumentException invalidPoint) {
                return null;
            }
        }
    }

    static final class G2Point {
        private final SM9G2Point point;

        private G2Point(SM9G2Point point) {
            this.point = point;
        }

        boolean isInfinity() {
            return point.isInfinity();
        }

        boolean equalsAffine(G2Point other) {
            return other != null && point.equals(other.point);
        }

        G2Point addFull(G2Point other) {
            return new G2Point(point.add(other.point));
        }

        G2Point mul(BigInteger scalar) {
            return new G2Point(point.multiply(scalar));
        }

        byte[] toUncompressedOctets() {
            return point.getEncoded();
        }

        byte[] toOctets(boolean compressed) {
            byte[] encoded = toUncompressedOctets();
            return compressed ? compress(encoded) : encoded;
        }

        static G2Point fromOctets(byte[] octets) {
            if (octets == null) {
                return null;
            }
            if (octets.length == 65 && (octets[0] == 2 || octets[0] == 3)) {
                byte[] full = expandG2(octets);
                if (full == null) {
                    return null;
                }
                try {
                    return fromUncompressedOctets(full);
                } finally {
                    Arrays.fill(full, (byte) 0);
                }
            }
            return fromUncompressedOctets(octets);
        }

        static G2Point fromUncompressedOctets(byte[] octets) {
            if (octets == null || octets.length != 129 || octets[0] != 4) {
                return null;
            }
            try {
                // 两种输入始终经过 BC 的坐标范围、扭曲线方程和阶 N 子群校验。
                return new G2Point(SM9G2Point.decode(octets));
            } catch (IllegalArgumentException invalidPoint) {
                return null;
            }
        }
    }

    static final class Fp12 {
        private final org.bouncycastle.math.ec.sm9.Fp12 value;

        private Fp12(org.bouncycastle.math.ec.sm9.Fp12 value) {
            this.value = value;
        }

        boolean sameValue(Fp12 other) {
            return value.equals(other.value);
        }

        Fp12 mul(Fp12 other) {
            return new Fp12(value.multiply(other.value));
        }

        Fp12 pow(BigInteger exponent) {
            return new Fp12(value.powSecure(exponent));
        }

        // 仅供主公钥确定的公开配对值使用。首次使用走通用路径，避免为一次性密钥
        // 建立约 24 KiB 的表。并发首次调用只可能多执行通用路径，不影响结果。
        private volatile boolean used;

        Fp12 powPublicBase(BigInteger exponent) {
            if (!used) {
                used = true;
                return pow(exponent);
            }
            return new Fp12(value.powSecureFixedBase(exponent));
        }

        byte[] toBytes() {
            return SM9Pairing.toBytes(value);
        }
    }

    static Fp12 pairing(G2Point q, G1Point p) {
        if (q == null || p == null || q.isInfinity() || p.isInfinity()) {
            // 空乘积给出目标群单位元。协议解码拒绝无穷远点。
            return new Fp12(SM9Pairing.multiPair(new ECPoint[0], new SM9G2Point[0]));
        }
        return new Fp12(SM9Pairing.pairing(p.point, q.point));
    }

    private static byte[] compress(byte[] uncompressed) {
        // G2 的 Fp2 元素高次项在前，Y 的常数项位于最后 32 字节。
        byte[] out = Arrays.copyOf(uncompressed, 1 + uncompressed.length / 2);
        out[0] = (byte) (2 | (uncompressed[uncompressed.length - 1] & 1));
        Arrays.fill(uncompressed, (byte) 0);
        return out;
    }

    // p ≡ 5 (mod 8)。仅用于压缩点解码，按 Atkin 公式开方并验证。
    private static BigInteger sqrt(BigInteger a) {
        BigInteger twice = a.shiftLeft(1).mod(P);
        BigInteger v = twice.modPow(ATKIN_EXPONENT, P);
        BigInteger i = twice.multiply(v.pow(2)).mod(P);
        BigInteger root = a.multiply(v).multiply(i.subtract(ONE)).mod(P);
        return root.pow(2).mod(P).equals(a) ? root : null;
    }

    private static BigInteger half(BigInteger x) {
        BigInteger reduced = x.mod(P);
        return (reduced.testBit(0) ? reduced.add(P) : reduced).shiftRight(1);
    }

    /**
     * 恢复 G2 压缩点，Fp2 = Fp[u]/(u² + 2)，编码中 X = x1 || x0。
     *
     * @param compressed 已检查长度和前缀的 65 字节点编码
     * @return 供 BC 解码及校验子群的未压缩点，坐标无效时返回 {@code null}
     */
    private static byte[] expandG2(byte[] compressed) {
        BigInteger x1 = BigIntegers.fromUnsignedByteArray(compressed, 1, 32);
        BigInteger x0 = BigIntegers.fromUnsignedByteArray(compressed, 33, 32);
        if (x0.compareTo(P) >= 0 || x1.compareTo(P) >= 0) {
            return null;
        }
        // a + b u = (x0 + x1 u)^3 + 5u。
        BigInteger x0Squared = x0.pow(2);
        BigInteger twiceX1Squared = x1.pow(2).shiftLeft(1);
        BigInteger a = x0.multiply(x0Squared.subtract(THREE.multiply(twiceX1Squared))).mod(P);
        BigInteger b = x1.multiply(THREE.multiply(x0Squared).subtract(twiceX1Squared)).add(FIVE).mod(P);
        BigInteger y0;
        BigInteger y1;
        if (b.signum() == 0) {
            y0 = sqrt(a);
            if (y0 == null) {
                y0 = BigInteger.ZERO;
                y1 = sqrt(half(a.negate()));
                if (y1 == null) {
                    return null;
                }
            } else {
                y1 = BigInteger.ZERO;
            }
        } else {
            // 2y0² = a ± sqrt(a² + 2b²)，2y0*y1 = b。
            BigInteger norm = sqrt(a.pow(2).add(b.pow(2).shiftLeft(1)).mod(P));
            if (norm == null) {
                return null;
            }
            y0 = sqrt(half(a.add(norm)));
            if (y0 == null) {
                y0 = sqrt(half(a.subtract(norm)));
            }
            if (y0 == null || y0.signum() == 0) {
                return null;
            }
            y1 = b.multiply(y0.shiftLeft(1).modInverse(P)).mod(P);
        }
        boolean odd = compressed[0] == 3;
        if (y0.testBit(0) != odd) {
            if (y0.signum() == 0) {
                return null;
            }
            y0 = P.subtract(y0);
            y1 = y1.negate().mod(P);
        }
        byte[] full = Arrays.copyOf(compressed, 129);
        full[0] = 4;
        BigIntegers.asUnsignedByteArray(y1, full, 65, 32);
        BigIntegers.asUnsignedByteArray(y0, full, 97, 32);
        return full;
    }
}
