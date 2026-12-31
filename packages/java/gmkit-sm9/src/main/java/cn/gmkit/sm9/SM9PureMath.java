package cn.gmkit.sm9;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * GM/T 0044.1~4-2025 与 GM/T 0044.5-2016（GB/T 38635.1~2-2020 附录 A BN256 曲线参数）
 * 纯 Java 塔式扩域（Fp -> Fp2 -> Fp4 -> Fp12）、G1/G2 曲线群与 R-ate 双线性对实现。
 * <p>
 * 扩域表示、Frobenius 常数、Miller 循环与字节序与 GmSSL 3.1.1（d655c06）逐位对齐。
 */
final class SM9PureMath {

    static final BigInteger ZERO = BigInteger.ZERO;
    static final BigInteger ONE = BigInteger.ONE;
    static final BigInteger THREE = BigInteger.valueOf(3L);
    static final BigInteger FIVE = BigInteger.valueOf(5L);
    static final BigInteger NINE = BigInteger.valueOf(9L);

    /** BN256 基域素数 p（GM/T 0044.5-2016 / GB/T 38635.2-2020 附录 A）。 */
    static final BigInteger P = new BigInteger(
        "b640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457d", 16);

    /** BN256 素数阶 n（GM/T 0044.5-2016 / GB/T 38635.2-2020 附录 A）。 */
    static final BigInteger N = new BigInteger(
        "b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25", 16);

    static final BigInteger N_MINUS_ONE = N.subtract(ONE);

    private static final BigInteger ALPHA1 = new BigInteger(
        "3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698b", 16);
    private static final BigInteger ALPHA2 = new BigInteger(
        "f300000002a3a6f2780272354f8b78f4d5fc11967be65334", 16);
    private static final BigInteger ALPHA3 = new BigInteger(
        "6c648de5dc0a3f2cf55acc93ee0baf159f9d411806dc5177f5b21fd3da24d011", 16);
    private static final BigInteger ALPHA4 = new BigInteger(
        "f300000002a3a6f2780272354f8b78f4d5fc11967be65333", 16);
    private static final BigInteger ALPHA5 = new BigInteger(
        "2d40a38cf6983351711e5f99520347cc57d778a9f8ff4c8a4c949c7fa2a96686", 16);
    private static final Fp2 BETA = new Fp2(ALPHA3, ZERO);

    private static final BigInteger FINAL_EXP_A2 = new BigInteger(
        "d8000000019062ed0000b98b0cb27659", 16);
    private static final BigInteger FINAL_EXP_A3 = new BigInteger(
        "2400000000215d941", 16);

    private static final String MILLER_ABITS =
        "00100000000000000000000000000000000000010000101100020200101000020";

    /** G1 生成元 P1。 */
    static final G1Point P1 = new G1Point(
        new BigInteger("93de051d62bf718ff5ed0704487d01d6e1e4086909dc3280e8c4e4817c66dddd", 16),
        new BigInteger("21fe8dda4f21e607631065125c395bbc1c1c00cbfa6024350c464cd70a3ea616", 16),
        ONE);

    /** G2 生成元 P2。 */
    static final G2Point P2 = new G2Point(
        new Fp2(
            new BigInteger("3722755292130b08d2aab97fd34ec120ee265948d19c17abf9b7213baf82d65b", 16),
            new BigInteger("85aef3d078640c98597b6027b441a01ff1dd2c190f5e93c454806c11d8806141", 16)),
        new Fp2(
            new BigInteger("a7cf28d519be3da65f3170153d278ff247efba98a71a08116215bba5c999a7c7", 16),
            new BigInteger("17509b092e845c1266ba0d262cbee6ed0736a96fa347c8bd856dc76b84ebeb96", 16)),
        Fp2.ONE);

    private SM9PureMath() {
    }

    static BigInteger fpAdd(BigInteger a, BigInteger b) {
        BigInteger r = a.add(b);
        return r.compareTo(P) >= 0 ? r.subtract(P) : r;
    }

    static BigInteger fpSub(BigInteger a, BigInteger b) {
        BigInteger r = a.subtract(b);
        return r.signum() < 0 ? r.add(P) : r;
    }

    static BigInteger fpNeg(BigInteger a) {
        return a.signum() == 0 ? ZERO : P.subtract(a);
    }

    static BigInteger fpDbl(BigInteger a) {
        return fpAdd(a, a);
    }

    static BigInteger fpTri(BigInteger a) {
        return fpAdd(fpDbl(a), a);
    }

    static BigInteger fpDiv2(BigInteger a) {
        return a.testBit(0) ? a.add(P).shiftRight(1) : a.shiftRight(1);
    }

    static BigInteger fpMul(BigInteger a, BigInteger b) {
        return a.multiply(b).mod(P);
    }

    static BigInteger fpSqr(BigInteger a) {
        return a.multiply(a).mod(P);
    }

    static BigInteger fpInv(BigInteger a) {
        return a.modInverse(P);
    }

    private static final BigInteger ATKIN_EXPONENT = P.subtract(FIVE).shiftRight(3);

    // p = 5 (mod 8)。Atkin 固定指数公式仅用于解码点，BigInteger 本身不承诺常量时间。
    static BigInteger fpSqrt(BigInteger a) {
        BigInteger twice = fpDbl(a);
        BigInteger v = twice.modPow(ATKIN_EXPONENT, P);
        BigInteger i = fpMul(twice, fpSqr(v));
        BigInteger root = fpMul(fpMul(a, v), fpSub(i, ONE));
        return fpSqr(root).equals(a) ? root : null;
    }

    static byte[] toBytes32(BigInteger x) {
        byte[] raw = x.toByteArray();
        if (raw.length == 32) {
            return raw;
        }
        byte[] out = new byte[32];
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    static BigInteger fromFpBytes(byte[] buf, int offset) {
        byte[] slice = new byte[32];
        System.arraycopy(buf, offset, slice, 0, 32);
        BigInteger v = new BigInteger(1, slice);
        return v.compareTo(P) < 0 ? v : null;
    }

    /** 二次扩域 Fp2 = Fp[u] / (u^2 + 2)，表示 a0 + a1 * u。 */
    static final class Fp2 {
        // 导入公钥可能先初始化 Fp2。避免经外部类的 P2 再次读取未赋值的 Fp2.ONE。
        static final Fp2 ZERO_FP2 = new Fp2(BigInteger.ZERO, BigInteger.ZERO);
        static final Fp2 ONE = new Fp2(BigInteger.ONE, BigInteger.ZERO);
        static final Fp2 FIVE_U = new Fp2(BigInteger.ZERO, BigInteger.valueOf(5L));

        final BigInteger a0;
        final BigInteger a1;

        Fp2(BigInteger a0, BigInteger a1) {
            this.a0 = a0;
            this.a1 = a1;
        }

        boolean isZero() {
            return a0.signum() == 0 && a1.signum() == 0;
        }

        boolean isOne() {
            return a0.equals(SM9PureMath.ONE) && a1.signum() == 0;
        }

        boolean equ(Fp2 other) {
            return a0.equals(other.a0) && a1.equals(other.a1);
        }

        Fp2 add(Fp2 b) {
            return new Fp2(fpAdd(a0, b.a0), fpAdd(a1, b.a1));
        }

        Fp2 sub(Fp2 b) {
            return new Fp2(fpSub(a0, b.a0), fpSub(a1, b.a1));
        }

        Fp2 neg() {
            return new Fp2(fpNeg(a0), fpNeg(a1));
        }

        Fp2 dbl() {
            return new Fp2(fpDbl(a0), fpDbl(a1));
        }

        Fp2 tri() {
            return new Fp2(fpTri(a0), fpTri(a1));
        }

        Fp2 div2() {
            return new Fp2(fpDiv2(a0), fpDiv2(a1));
        }

        Fp2 conjugate() {
            return new Fp2(a0, fpNeg(a1));
        }

        Fp2 mulFp(BigInteger k) {
            return new Fp2(fpMul(a0, k), fpMul(a1, k));
        }

        Fp2 mul(Fp2 b) {
            // Karatsuba（3 次 Fp 乘法）：u^2 = -2
            BigInteger t0 = fpMul(a0, b.a0);
            BigInteger t1 = fpMul(a1, b.a1);
            BigInteger r0 = fpSub(t0, fpDbl(t1));
            BigInteger r1 = fpSub(fpSub(fpMul(fpAdd(a0, a1), fpAdd(b.a0, b.a1)), t0), t1);
            return new Fp2(r0, r1);
        }

        Fp2 mulU(Fp2 b) {
            // (a * b) * u，其中 u^2 = -2（Karatsuba 3 次 Fp 乘法）
            BigInteger t0 = fpMul(a0, b.a0);
            BigInteger t1 = fpMul(a1, b.a1);
            BigInteger cross = fpSub(fpSub(fpMul(fpAdd(a0, a1), fpAdd(b.a0, b.a1)), t0), t1);
            BigInteger r0 = fpNeg(fpDbl(cross));
            BigInteger r1 = fpSub(t0, fpDbl(t1));
            return new Fp2(r0, r1);
        }

        Fp2 aMulU() {
            return new Fp2(fpNeg(fpDbl(a1)), a0);
        }

        Fp2 sqr() {
            // 2 次 Fp 乘法：(a0 + a1)*(a0 - 2*a1) + a0*a1 = a0^2 - 2*a1^2
            BigInteger ab = fpMul(a0, a1);
            BigInteger r0 = fpAdd(fpMul(fpAdd(a0, a1), fpSub(a0, fpDbl(a1))), ab);
            BigInteger r1 = fpDbl(ab);
            return new Fp2(r0, r1);
        }

        Fp2 sqrU() {
            BigInteger ab = fpMul(a0, a1);
            BigInteger r0 = fpNeg(fpDbl(fpDbl(ab)));
            BigInteger r1 = fpAdd(fpMul(fpAdd(a0, a1), fpSub(a0, fpDbl(a1))), ab);
            return new Fp2(r0, r1);
        }

        // (b0 + b1*u)^2 = a0 + a1*u，先求范数的平方根，再恢复 b0、b1。
        Fp2 sqrt() {
            Fp2 root;
            if (a1.signum() == 0) {
                BigInteger b0 = fpSqrt(a0);
                if (b0 != null) {
                    return new Fp2(b0, ZERO);
                }
                BigInteger b1 = fpSqrt(fpDiv2(fpNeg(a0)));
                root = b1 == null ? null : new Fp2(ZERO, b1);
            } else {
                BigInteger norm = fpSqrt(fpAdd(fpSqr(a0), fpDbl(fpSqr(a1))));
                if (norm == null) {
                    return null;
                }
                BigInteger b0 = fpSqrt(fpDiv2(fpAdd(a0, norm)));
                if (b0 == null) {
                    b0 = fpSqrt(fpDiv2(fpSub(a0, norm)));
                }
                if (b0 == null || b0.signum() == 0) {
                    return null;
                }
                root = new Fp2(b0, fpMul(a1, fpInv(fpDbl(b0))));
            }
            return root != null && root.sqr().equ(this) ? root : null;
        }

        Fp2 inv() {
            if (a0.signum() == 0) {
                return new Fp2(ZERO, fpNeg(fpInv(fpDbl(a1))));
            }
            if (a1.signum() == 0) {
                return new Fp2(fpInv(a0), ZERO);
            }
            BigInteger k = fpInv(fpAdd(fpSqr(a0), fpDbl(fpSqr(a1))));
            return new Fp2(fpMul(a0, k), fpNeg(fpMul(a1, k)));
        }

        void writeBytes(byte[] out, int offset) {
            // GmSSL sm9_fp2_to_bytes: 高次项 a[1] 在前，常数项 a[0] 在后。
            System.arraycopy(toBytes32(a1), 0, out, offset, 32);
            System.arraycopy(toBytes32(a0), 0, out, offset + 32, 32);
        }

        static Fp2 fromBytes(byte[] in, int offset) {
            BigInteger a1 = fromFpBytes(in, offset);
            BigInteger a0 = fromFpBytes(in, offset + 32);
            if (a1 == null || a0 == null) {
                return null;
            }
            return new Fp2(a0, a1);
        }
    }

    /** 四次扩域 Fp4 = Fp2[v] / (v^2 - u)，表示 b0 + b1 * v。 */
    static final class Fp4 {
        static final Fp4 ZERO_FP4 = new Fp4(Fp2.ZERO_FP2, Fp2.ZERO_FP2);
        static final Fp4 ONE = new Fp4(Fp2.ONE, Fp2.ZERO_FP2);

        final Fp2 b0;
        final Fp2 b1;

        Fp4(Fp2 b0, Fp2 b1) {
            this.b0 = b0;
            this.b1 = b1;
        }

        boolean isZero() {
            return b0.isZero() && b1.isZero();
        }

        boolean isOne() {
            return b0.isOne() && b1.isZero();
        }

        boolean equ(Fp4 other) {
            return b0.equ(other.b0) && b1.equ(other.b1);
        }

        Fp4 add(Fp4 o) {
            return new Fp4(b0.add(o.b0), b1.add(o.b1));
        }

        Fp4 sub(Fp4 o) {
            return new Fp4(b0.sub(o.b0), b1.sub(o.b1));
        }

        Fp4 neg() {
            return new Fp4(b0.neg(), b1.neg());
        }

        Fp4 dbl() {
            return new Fp4(b0.dbl(), b1.dbl());
        }

        Fp4 div2() {
            return new Fp4(b0.div2(), b1.div2());
        }

        Fp4 conjugate() {
            return new Fp4(b0, b1.neg());
        }

        Fp4 mulFp(BigInteger k) {
            return new Fp4(b0.mulFp(k), b1.mulFp(k));
        }

        Fp4 mul(Fp4 o) {
            Fp2 r0 = b0.mul(o.b0).add(b1.mulU(o.b1));
            Fp2 r1 = b0.mul(o.b1).add(b1.mul(o.b0));
            return new Fp4(r0, r1);
        }

        Fp4 mulV(Fp4 o) {
            Fp2 r0 = b0.mulU(o.b1).add(b1.mulU(o.b0));
            Fp2 r1 = b0.mul(o.b0).add(b1.mulU(o.b1));
            return new Fp4(r0, r1);
        }

        Fp4 aMulV() {
            return new Fp4(b1.aMulU(), b0);
        }

        Fp4 sqr() {
            Fp2 r0 = b0.sqr().add(b1.sqrU());
            Fp2 r1 = b0.mul(b1).dbl();
            return new Fp4(r0, r1);
        }

        Fp4 sqrV() {
            Fp2 r0 = b0.mulU(b1).dbl();
            Fp2 r1 = b0.sqr().add(b1.sqrU());
            return new Fp4(r0, r1);
        }

        Fp4 inv() {
            Fp2 k = b1.sqrU().sub(b0.sqr()).inv();
            return new Fp4(b0.mul(k).neg(), b1.mul(k));
        }

        void writeBytes(byte[] out, int offset) {
            b1.writeBytes(out, offset);
            b0.writeBytes(out, offset + 64);
        }
    }

    /** 十二次扩域 Fp12 = Fp4[w] / (w^3 - v)，表示 c0 + c1 * w + c2 * w^2。 */
    static final class Fp12 {
        static final Fp12 ZERO_FP12 = new Fp12(Fp4.ZERO_FP4, Fp4.ZERO_FP4, Fp4.ZERO_FP4);
        static final Fp12 ONE = new Fp12(Fp4.ONE, Fp4.ZERO_FP4, Fp4.ZERO_FP4);

        final Fp4 c0;
        final Fp4 c1;
        final Fp4 c2;

        Fp12(Fp4 c0, Fp4 c1, Fp4 c2) {
            this.c0 = c0;
            this.c1 = c1;
            this.c2 = c2;
        }

        boolean isZero() {
            return c0.isZero() && c1.isZero() && c2.isZero();
        }

        Fp12 mul(Fp12 b) {
            Fp4 r0 = c0.mul(b.c0).add(c1.mulV(b.c2)).add(c2.mulV(b.c1));
            Fp4 r1 = c0.mul(b.c1).add(c1.mul(b.c0)).add(c2.mulV(b.c2));
            Fp4 r2 = c0.mul(b.c2).add(c1.mul(b.c1)).add(c2.mul(b.c0));
            return new Fp12(r0, r1, r2);
        }

        Fp12 sqr() {
            Fp4 h0 = c0.sqr();
            Fp4 h1 = c2.sqr();
            Fp4 s0 = c2.add(c0);
            Fp4 s1 = s0.sub(c1).sqr();
            s0 = s0.add(c1).sqr();
            Fp4 s2 = c1.mul(c2).dbl();
            Fp4 s3 = s0.add(s1).div2();
            Fp4 h2 = s3.sub(h1).sub(h0);
            h1 = h1.aMulV().add(s0).sub(s2).sub(s3);
            h0 = h0.add(s2.aMulV());
            return new Fp12(h0, h1, h2);
        }

        Fp12 inv() {
            if (c2.isZero()) {
                Fp4 k = c0.sqr().mul(c0).add(c1.sqrV().mul(c1)).inv();
                return new Fp12(
                    c0.sqr().mul(k),
                    c0.mul(c1).mul(k).neg(),
                    c1.sqr().mul(k));
            }
            Fp4 t0 = c1.sqr().sub(c0.mul(c2));
            Fp4 t1 = c0.mul(c1).sub(c2.sqrV());
            Fp4 t2 = c0.sqr().sub(c1.mulV(c2));
            Fp4 t3 = c2.mul(t1.sqr().sub(t0.mul(t2)).inv());
            return new Fp12(t2.mul(t3), t1.mul(t3).neg(), t0.mul(t3));
        }

        Fp12 pow(BigInteger k) {
            Fp12 result = ONE;
            int bits = k.bitLength();
            for (int i = bits - 1; i >= 0; i--) {
                result = result.sqr();
                if (k.testBit(i)) {
                    result = result.mul(this);
                }
            }
            return result;
        }

        Fp12 frobenius() {
            Fp4 ra = new Fp4(c0.b0.conjugate(), c0.b1.conjugate().mulFp(ALPHA3));
            Fp4 rb = new Fp4(c1.b0.conjugate().mulFp(ALPHA1), c1.b1.conjugate().mulFp(ALPHA4));
            Fp4 rc = new Fp4(c2.b0.conjugate().mulFp(ALPHA2), c2.b1.conjugate().mulFp(ALPHA5));
            return new Fp12(ra, rb, rc);
        }

        Fp12 frobenius2() {
            return new Fp12(
                c0.conjugate(),
                c1.conjugate().mulFp(ALPHA2),
                c2.conjugate().mulFp(ALPHA4));
        }

        Fp12 frobenius3() {
            Fp4 ra = new Fp4(c0.b0.conjugate(), c0.b1.conjugate().mul(BETA).neg());
            Fp4 rb = new Fp4(c1.b0.conjugate().mul(BETA), c1.b1.conjugate());
            Fp4 rc = new Fp4(c2.b0.conjugate().neg(), c2.b1.conjugate().mul(BETA));
            return new Fp12(ra, rb, rc);
        }

        Fp12 frobenius6() {
            return new Fp12(c0.conjugate(), c1.conjugate().neg(), c2.conjugate());
        }

        byte[] toBytes() {
            byte[] out = new byte[384];
            c2.writeBytes(out, 0);
            c1.writeBytes(out, 128);
            c0.writeBytes(out, 256);
            return out;
        }
    }

    /** G1 群点 E(Fp): y^2 = x^3 + 5（雅可比射影坐标 X, Y, Z）。 */
    static final class G1Point {
        static final G1Point INFINITY = new G1Point(BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO);

        final BigInteger X;
        final BigInteger Y;
        final BigInteger Z;

        G1Point(BigInteger X, BigInteger Y, BigInteger Z) {
            this.X = X;
            this.Y = Y;
            this.Z = Z;
        }

        boolean isInfinity() {
            return Z.signum() == 0;
        }

        BigInteger[] toAffine() {
            if (Z.equals(ONE)) {
                return new BigInteger[]{X, Y};
            }
            BigInteger zInv = fpInv(Z);
            BigInteger zInv2 = fpSqr(zInv);
            return new BigInteger[]{
                fpMul(X, zInv2),
                fpMul(Y, fpMul(zInv, zInv2))
            };
        }

        boolean isOnCurve() {
            if (isInfinity()) {
                return false;
            }
            BigInteger[] xy = toAffine();
            BigInteger lhs = fpSqr(xy[1]);
            BigInteger rhs = fpAdd(fpMul(fpSqr(xy[0]), xy[0]), FIVE);
            return lhs.equals(rhs);
        }

        G1Point dbl() {
            if (isInfinity()) {
                return this;
            }
            BigInteger t2 = fpTri(fpSqr(X));
            BigInteger y3 = fpDbl(Y);
            BigInteger z3 = fpMul(y3, Z);
            y3 = fpSqr(y3);
            BigInteger t3 = fpMul(y3, X);
            y3 = fpDiv2(fpSqr(y3));
            BigInteger x3 = fpSub(fpSqr(t2), fpDbl(t3));
            BigInteger t1 = fpMul(fpSub(t3, x3), t2);
            y3 = fpSub(t1, y3);
            return new G1Point(x3, y3, z3);
        }

        G1Point add(G1Point q) {
            if (q.isInfinity()) {
                return this;
            }
            if (isInfinity()) {
                return q;
            }
            BigInteger[] qxy = q.toAffine();
            BigInteger z1Sq = fpSqr(Z);
            BigInteger t1 = fpSub(fpMul(z1Sq, qxy[0]), X);
            BigInteger t2 = fpSub(fpMul(fpMul(z1Sq, Z), qxy[1]), Y);
            if (t1.signum() == 0) {
                return t2.signum() == 0 ? q.dbl() : INFINITY;
            }
            BigInteger z3 = fpMul(Z, t1);
            BigInteger t3 = fpSqr(t1);
            BigInteger t4 = fpMul(t3, t1);
            t3 = fpMul(t3, X);
            BigInteger x3 = fpSub(fpSub(fpSqr(t2), fpDbl(t3)), t4);
            t3 = fpMul(fpSub(t3, x3), t2);
            t4 = fpMul(t4, Y);
            BigInteger y3 = fpSub(t3, t4);
            return new G1Point(x3, y3, z3);
        }

        G1Point mul(BigInteger k) {
            if (isInfinity() || k.signum() == 0) {
                return INFINITY;
            }
            // 先将基点一次性归一化为仿射坐标（Z = 1），消除循环内每次混合加法的 modInverse 开销。
            G1Point base;
            if (Z.equals(ONE)) {
                base = this;
            } else {
                BigInteger[] xy = toAffine();
                base = new G1Point(xy[0], xy[1], ONE);
            }
            G1Point q = INFINITY;
            int bits = k.bitLength();
            for (int i = bits - 1; i >= 0; i--) {
                q = q.dbl();
                if (k.testBit(i)) {
                    q = q.add(base);
                }
            }
            return q;
        }

        boolean equalsAffine(G1Point other) {
            if (other == null) {
                return false;
            }
            if (isInfinity() || other.isInfinity()) {
                return isInfinity() && other.isInfinity();
            }
            BigInteger[] a = toAffine();
            BigInteger[] b = other.toAffine();
            return a[0].equals(b[0]) && a[1].equals(b[1]);
        }

        byte[] toUncompressedOctets() {
            BigInteger[] xy = toAffine();
            byte[] out = new byte[65];
            out[0] = 0x04;
            System.arraycopy(toBytes32(xy[0]), 0, out, 1, 32);
            System.arraycopy(toBytes32(xy[1]), 0, out, 33, 32);
            return out;
        }

        byte[] toOctets(boolean compressed) {
            if (!compressed) {
                return toUncompressedOctets();
            }
            BigInteger[] xy = toAffine();
            byte[] out = new byte[33];
            out[0] = (byte) (xy[1].testBit(0) ? 3 : 2);
            System.arraycopy(toBytes32(xy[0]), 0, out, 1, 32);
            return out;
        }

        // KEM、IBE、KEX 统一转录未压缩坐标，不含点格式字节。
        byte[] xyBytes() {
            return Arrays.copyOfRange(toUncompressedOctets(), 1, 65);
        }

        static G1Point fromOctets(byte[] octets) {
            if (octets == null || octets.length != 33 || (octets[0] != 2 && octets[0] != 3)) {
                return fromUncompressedOctets(octets);
            }
            BigInteger x = fromFpBytes(octets, 1);
            if (x == null) {
                return null;
            }
            BigInteger y = fpSqrt(fpAdd(fpMul(fpSqr(x), x), FIVE));
            if (y == null) {
                return null;
            }
            boolean odd = octets[0] == 3;
            if (y.testBit(0) != odd) {
                y = fpNeg(y);
            }
            return y.testBit(0) == odd ? new G1Point(x, y, ONE) : null;
        }

        static G1Point fromUncompressedOctets(byte[] octets) {
            if (octets == null || octets.length != 65 || octets[0] != 0x04) {
                return null;
            }
            BigInteger x = fromFpBytes(octets, 1);
            BigInteger y = fromFpBytes(octets, 33);
            if (x == null || y == null) {
                return null;
            }
            G1Point p = new G1Point(x, y, ONE);
            return p.isOnCurve() ? p : null;
        }
    }

    /** G2 扭曲线群点 E'(Fp2): y^2 = x^3 + 5u（雅可比射影坐标 X, Y, Z）。 */
    static final class G2Point {
        static final G2Point INFINITY = new G2Point(Fp2.ONE, Fp2.ONE, Fp2.ZERO_FP2);

        final Fp2 X;
        final Fp2 Y;
        final Fp2 Z;

        G2Point(Fp2 X, Fp2 Y, Fp2 Z) {
            this.X = X;
            this.Y = Y;
            this.Z = Z;
        }

        boolean isInfinity() {
            return Z.isZero();
        }

        Fp2[] toAffine() {
            if (Z.isOne()) {
                return new Fp2[]{X, Y};
            }
            Fp2 zInv = Z.inv();
            Fp2 zInv2 = zInv.sqr();
            return new Fp2[]{
                X.mul(zInv2),
                Y.mul(zInv).mul(zInv2)
            };
        }

        boolean isOnCurve() {
            if (isInfinity()) {
                return false;
            }
            Fp2[] xy = toAffine();
            Fp2 lhs = xy[1].sqr();
            Fp2 rhs = xy[0].sqr().mul(xy[0]).add(Fp2.FIVE_U);
            return lhs.equ(rhs);
        }

        G2Point neg() {
            return new G2Point(X, Y.neg(), Z);
        }

        G2Point dbl() {
            if (isInfinity()) {
                return this;
            }
            Fp2 t2 = X.sqr().tri();
            Fp2 y3 = Y.dbl();
            Fp2 z3 = y3.mul(Z);
            y3 = y3.sqr();
            Fp2 t3 = y3.mul(X);
            y3 = y3.sqr().div2();
            Fp2 x3 = t2.sqr().sub(t3.dbl());
            Fp2 t1 = t3.sub(x3).mul(t2);
            y3 = t1.sub(y3);
            return new G2Point(x3, y3, z3);
        }

        G2Point addFull(G2Point q) {
            if (q.isInfinity()) {
                return this;
            }
            if (isInfinity()) {
                return q;
            }
            Fp2 t1 = Z.sqr();
            Fp2 t2 = q.Z.sqr();
            Fp2 t3 = q.X.mul(t1);
            Fp2 t4 = X.mul(t2);
            Fp2 t5 = t3.add(t4);
            t3 = t3.sub(t4);
            t1 = t1.mul(Z).mul(q.Y);
            t2 = t2.mul(q.Z).mul(Y);
            Fp2 t6 = t1.add(t2);
            t1 = t1.sub(t2);
            if (t3.isZero()) {
                return t1.isZero() ? dbl() : INFINITY;
            }
            t6 = t1.sqr();
            Fp2 t7 = t3.mul(Z).mul(q.Z);
            Fp2 t8 = t3.sqr();
            t5 = t5.mul(t8);
            t3 = t3.mul(t8);
            t4 = t4.mul(t8);
            t6 = t6.sub(t5);
            t4 = t4.sub(t6);
            t1 = t1.mul(t4);
            t2 = t2.mul(t3);
            t1 = t1.sub(t2);
            return new G2Point(t6, t1, t7);
        }

        G2Point mul(BigInteger k) {
            if (isInfinity() || k.signum() == 0) {
                return INFINITY;
            }
            G2Point base;
            if (Z.isOne()) {
                base = this;
            } else {
                Fp2[] xy = toAffine();
                base = new G2Point(xy[0], xy[1], Fp2.ONE);
            }
            G2Point q = INFINITY;
            int bits = k.bitLength();
            for (int i = bits - 1; i >= 0; i--) {
                q = q.dbl();
                if (k.testBit(i)) {
                    q = q.addFull(base);
                }
            }
            return q;
        }

        boolean equalsAffine(G2Point other) {
            if (other == null) {
                return false;
            }
            if (isInfinity() || other.isInfinity()) {
                return isInfinity() && other.isInfinity();
            }
            Fp2[] a = toAffine();
            Fp2[] b = other.toAffine();
            return a[0].equ(b[0]) && a[1].equ(b[1]);
        }

        G2Point pi1() {
            return new G2Point(
                X.conjugate(),
                Y.conjugate(),
                Z.conjugate().mulFp(ALPHA1));
        }

        G2Point negPi2() {
            return new G2Point(
                X,
                Y.neg(),
                Z.mulFp(ALPHA2));
        }

        byte[] toUncompressedOctets() {
            Fp2[] xy = toAffine();
            byte[] out = new byte[129];
            out[0] = 0x04;
            xy[0].writeBytes(out, 1);
            xy[1].writeBytes(out, 65);
            return out;
        }

        byte[] toOctets(boolean compressed) {
            if (!compressed) {
                return toUncompressedOctets();
            }
            Fp2[] xy = toAffine();
            byte[] out = new byte[65];
            // Y 的低次常数项决定奇偶位，线上分量顺序仍为高次项在前。
            out[0] = (byte) (xy[1].a0.testBit(0) ? 3 : 2);
            xy[0].writeBytes(out, 1);
            return out;
        }

        static G2Point fromOctets(byte[] octets) {
            if (octets == null || octets.length != 65 || (octets[0] != 2 && octets[0] != 3)) {
                return fromUncompressedOctets(octets);
            }
            Fp2 x = Fp2.fromBytes(octets, 1);
            if (x == null) {
                return null;
            }
            Fp2 y = x.sqr().mul(x).add(Fp2.FIVE_U).sqrt();
            if (y == null) {
                return null;
            }
            boolean odd = octets[0] == 3;
            if (y.a0.testBit(0) != odd) {
                y = y.neg();
            }
            return y.a0.testBit(0) == odd ? checkedPoint(x, y) : null;
        }

        static G2Point fromUncompressedOctets(byte[] octets) {
            if (octets == null || octets.length != 129 || octets[0] != 0x04) {
                return null;
            }
            Fp2 x = Fp2.fromBytes(octets, 1);
            Fp2 y = Fp2.fromBytes(octets, 65);
            if (x == null || y == null) {
                return null;
            }
            return checkedPoint(x, y);
        }

        private static G2Point checkedPoint(Fp2 x, Fp2 y) {
            G2Point p = new G2Point(x, y, Fp2.ONE);
            // 同时检查扭曲线方程、阶 N 及 Frobenius 特征值 p mod N。
            return p.isOnCurve() && p.mul(N).isInfinity()
                && p.pi1().equalsAffine(p.mul(P.subtract(N))) ? p : null;
        }
    }

    private static Fp12[] evalGTangent(G2Point p, BigInteger xQ, BigInteger yQ) {
        Fp2 t0 = p.Z.sqr();
        Fp2 t1 = t0.mul(p.Z);
        Fp2 b1 = t1.mul(p.Y);
        Fp2 a1 = b1.mulFp(yQ).neg();

        t1 = p.X.sqr();
        t0 = t0.mul(t1).mulFp(xQ).tri();
        Fp2 a4 = t0.div2();

        t1 = t1.mul(p.X).tri().div2();
        Fp2 a0 = p.Y.sqr().sub(t1);

        Fp12 num = new Fp12(new Fp4(a0, a1), Fp4.ZERO_FP4, new Fp4(a4, Fp2.ZERO_FP2));
        Fp12 den = new Fp12(new Fp4(Fp2.ZERO_FP2, b1), Fp4.ZERO_FP4, Fp4.ZERO_FP4);
        return new Fp12[]{num, den};
    }

    private static Fp12[] evalGLine(G2Point t, G2Point p, BigInteger xQ, BigInteger yQ) {
        Fp2 t0 = p.Z.sqr();
        Fp2 t1 = t0.mul(t.X);
        t0 = t0.mul(p.Z);
        Fp2 t2 = t.Z.sqr();
        Fp2 t3 = t2.mul(p.X);
        t2 = t2.mul(t.Z).mul(p.Y);
        t1 = t1.sub(t3).mul(t.Z).mul(p.Z);
        Fp2 b1 = t1.mul(t0);
        t1 = t1.mul(p.Y);
        t3 = t0.mul(t.Y).sub(t2);
        Fp2 a4 = t0.mul(t3).mulFp(xQ);
        t3 = t3.mul(p.X).mul(p.Z);
        Fp2 a0 = t1.sub(t3);
        Fp2 a1 = b1.mulFp(yQ).neg();

        Fp12 num = new Fp12(new Fp4(a0, a1), Fp4.ZERO_FP4, new Fp4(a4, Fp2.ZERO_FP2));
        Fp12 den = new Fp12(new Fp4(Fp2.ZERO_FP2, b1), Fp4.ZERO_FP4, Fp4.ZERO_FP4);
        return new Fp12[]{num, den};
    }

    private static Fp12 finalExponent(Fp12 f) {
        Fp12 t0 = f.frobenius6().mul(f.inv());
        Fp12 g = t0.mul(t0.frobenius2());

        // Hard part: exact translation of sm9_final_exponent_hard_part
        t0 = g.pow(FINAL_EXP_A3).inv();
        Fp12 t1 = t0.mul(t0.frobenius());
        t0 = t0.mul(t1);
        Fp12 t2 = g.frobenius();
        Fp12 t3 = t2.mul(g).pow(NINE);
        t0 = t0.mul(t3);
        t3 = g.sqr().sqr();
        t0 = t0.mul(t3);
        t2 = t2.sqr().mul(t1);
        t1 = g.frobenius2().mul(t2);
        t2 = t1.pow(FINAL_EXP_A2);
        t0 = t2.mul(t0);
        return g.frobenius3().mul(t0);
    }

    /**
     * 计算 BN256 R-ate 双线性对 {@code e(P, Q)}，其中 {@code Q in G2}，{@code P in G1}。
     *
     * @param q G2 群点 Q
     * @param p G1 群点 P
     * @return 扩域元素 {@code Fp12}
     */
    static Fp12 pairing(G2Point q, G1Point p) {
        if (q == null || p == null || q.isInfinity() || p.isInfinity()) {
            return Fp12.ONE;
        }
        BigInteger[] pxy = p.toAffine();
        BigInteger xQ = pxy[0];
        BigInteger yQ = pxy[1];

        G2Point t = q;
        G2Point negQ = q.neg();
        Fp12 fNum = Fp12.ONE;
        Fp12 fDen = Fp12.ONE;

        for (int i = 0; i < MILLER_ABITS.length(); i++) {
            fNum = fNum.sqr();
            fDen = fDen.sqr();
            Fp12[] tan = evalGTangent(t, xQ, yQ);
            fNum = fNum.mul(tan[0]);
            fDen = fDen.mul(tan[1]);
            t = t.dbl();

            char bit = MILLER_ABITS.charAt(i);
            if (bit == '1') {
                Fp12[] line = evalGLine(t, q, xQ, yQ);
                fNum = fNum.mul(line[0]);
                fDen = fDen.mul(line[1]);
                t = t.addFull(q);
            } else if (bit == '2') {
                Fp12[] line = evalGLine(t, negQ, xQ, yQ);
                fNum = fNum.mul(line[0]);
                fDen = fDen.mul(line[1]);
                t = t.addFull(negQ);
            }
        }

        G2Point q1 = q.pi1();
        G2Point q2 = q.negPi2();

        Fp12[] line1 = evalGLine(t, q1, xQ, yQ);
        fNum = fNum.mul(line1[0]);
        fDen = fDen.mul(line1[1]);
        t = t.addFull(q1);

        Fp12[] line2 = evalGLine(t, q2, xQ, yQ);
        fNum = fNum.mul(line2[0]);
        fDen = fDen.mul(line2[1]);

        if (fDen.isZero()) {
            return Fp12.ONE;
        }
        return finalExponent(fNum.mul(fDen.inv()));
    }
}
