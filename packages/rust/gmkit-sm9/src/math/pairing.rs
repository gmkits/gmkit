//! SM9 R-ate pairing using the same tower, public parameters and coefficient
//! order as GmKit's SM9PureMath.java (GB/T 38635.2-2020, Annex A).
use super::{Fp, Fp2, Fr, G1, G2};
use core::ops::{Add, Mul, Neg, Sub};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{DefaultIsZeroes, Zeroizing};

pub(super) const ALPHA1: Fp =
    Fp::from_hex("3f23ea58e5720bdb843c6cfa9c08674947c5c86e0ddd04eda91d8354377b698b");
pub(super) const ALPHA2: Fp =
    Fp::from_hex("0000000000000000f300000002a3a6f2780272354f8b78f4d5fc11967be65334");
const ALPHA3: Fp = Fp::from_hex("6c648de5dc0a3f2cf55acc93ee0baf159f9d411806dc5177f5b21fd3da24d011");
const ALPHA4: Fp = Fp::from_hex("0000000000000000f300000002a3a6f2780272354f8b78f4d5fc11967be65333");
const ALPHA5: Fp = Fp::from_hex("2d40a38cf6983351711e5f99520347cc57d778a9f8ff4c8a4c949c7fa2a96686");

/// a + b v, with v² = u in Fp2.
#[derive(Clone, Copy)]
struct Fp4(Fp2, Fp2);

impl Add for Fp4 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0, self.1 + rhs.1)
    }
}

impl Sub for Fp4 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0, self.1 - rhs.1)
    }
}

impl Neg for Fp4 {
    type Output = Self;

    fn neg(self) -> Self {
        Self(-self.0, -self.1)
    }
}

impl Mul for Fp4 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        // Karatsuba cross term for (a + bv)(c + dv), with v² = u.
        let ac = self.0 * rhs.0;
        let bd = self.1 * rhs.1;
        let cross = (self.0 + self.1) * (rhs.0 + rhs.1) - ac - bd;
        Self(ac + bd.mul_u(), cross)
    }
}

impl ConstantTimeEq for Fp4 {
    fn ct_eq(&self, rhs: &Self) -> Choice {
        self.0.ct_eq(&rhs.0) & self.1.ct_eq(&rhs.1)
    }
}

impl ConditionallySelectable for Fp4 {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(
            Fp2::conditional_select(&a.0, &b.0, choice),
            Fp2::conditional_select(&a.1, &b.1, choice),
        )
    }
}

impl Fp4 {
    const ZERO: Self = Self(Fp2::ZERO, Fp2::ZERO);
    const ONE: Self = Self(Fp2::ONE, Fp2::ZERO);

    fn mul_v(self) -> Self {
        Self(self.1.mul_u(), self.0)
    }

    fn scale(self, k: Fp2) -> Self {
        Self(self.0 * k, self.1 * k)
    }

    fn scale_fp(self, k: Fp) -> Self {
        Self(self.0.scale(k), self.1.scale(k))
    }

    fn square(self) -> Self {
        Self(
            self.0.square() + self.1.square().mul_u(),
            (self.0 * self.1).double(),
        )
    }

    fn half(self) -> Self {
        Self(self.0.half(), self.1.half())
    }

    fn conjugate(self) -> Self {
        Self(self.0, -self.1)
    }

    fn inverse(self) -> Self {
        let norm = self.0.square() - self.1.square().mul_u();
        self.conjugate().scale(norm.inverse())
    }
}

/// c0 + c1 w + c2 w², with w³ = v in Fp4.
#[derive(Clone, Copy)]
struct Fp12 {
    c0: Fp4,
    c1: Fp4,
    c2: Fp4,
}

impl Default for Fp12 {
    fn default() -> Self {
        Self {
            c0: Fp4::ZERO,
            c1: Fp4::ZERO,
            c2: Fp4::ZERO,
        }
    }
}

impl DefaultIsZeroes for Fp12 {}

impl ConditionallySelectable for Fp12 {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self {
            c0: Fp4::conditional_select(&a.c0, &b.c0, choice),
            c1: Fp4::conditional_select(&a.c1, &b.c1, choice),
            c2: Fp4::conditional_select(&a.c2, &b.c2, choice),
        }
    }
}

impl Mul for Fp12 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        // Three diagonal products and three Karatsuba cross terms,
        // reduced with w³ = v, replace the nine schoolbook products.
        let p0 = self.c0 * rhs.c0;
        let p1 = self.c1 * rhs.c1;
        let p2 = self.c2 * rhs.c2;
        Self {
            c0: p0 + ((self.c1 + self.c2) * (rhs.c1 + rhs.c2) - p1 - p2).mul_v(),
            c1: (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - p0 - p1 + p2.mul_v(),
            c2: (self.c0 + self.c2) * (rhs.c0 + rhs.c2) - p0 - p2 + p1,
        }
    }
}

impl Fp12 {
    const ONE: Self = Self {
        c0: Fp4::ONE,
        c1: Fp4::ZERO,
        c2: Fp4::ZERO,
    };

    fn square(self) -> Self {
        let a2 = self.c0.square();
        let c2 = self.c2.square();
        let sum = self.c0 + self.c2;
        let plus = (sum + self.c1).square();
        let minus = (sum - self.c1).square();
        let even = (plus + minus).half();
        let bc = self.c1 * self.c2;
        let twice_bc = bc + bc;
        Self {
            c0: a2 + twice_bc.mul_v(),
            c1: c2.mul_v() + plus - twice_bc - even,
            c2: even - c2 - a2,
        }
    }

    fn inverse(self) -> Self {
        // Adjugate in the cubic extension. This also covers c2 = 0.
        let a = self.c0.square() - (self.c1 * self.c2).mul_v();
        let b = self.c2.square().mul_v() - self.c0 * self.c1;
        let c = self.c1.square() - self.c0 * self.c2;
        let norm = self.c0 * a + (self.c1 * c + self.c2 * b).mul_v();
        let inv = norm.inverse();
        Self {
            c0: a * inv,
            c1: b * inv,
            c2: c * inv,
        }
    }

    fn frobenius(self) -> Self {
        let Fp4(a, b) = self.c0;
        let Fp4(c, d) = self.c1;
        let Fp4(e, f) = self.c2;
        Self {
            c0: Fp4(a.conjugate(), b.conjugate().scale(ALPHA3)),
            c1: Fp4(c.conjugate().scale(ALPHA1), d.conjugate().scale(ALPHA4)),
            c2: Fp4(e.conjugate().scale(ALPHA2), f.conjugate().scale(ALPHA5)),
        }
    }

    fn frobenius2(self) -> Self {
        Self {
            c0: self.c0.conjugate(),
            c1: self.c1.conjugate().scale_fp(ALPHA2),
            c2: self.c2.conjugate().scale_fp(ALPHA4),
        }
    }

    fn frobenius6(self) -> Self {
        Self {
            c0: self.c0.conjugate(),
            c1: -self.c1.conjugate(),
            c2: self.c2.conjugate(),
        }
    }

    // Only accepts compile-time public constants in the final exponent.
    fn pow_public<const N: u128>(self) -> Self {
        let mut acc = Self::ONE;
        for bit in (0..(u128::BITS - N.leading_zeros())).rev() {
            acc = acc.square();
            if (N >> bit) & 1 != 0 {
                acc = acc * self;
            }
        }
        acc
    }

    fn final_exponent(self) -> Gt {
        const A2: u128 = 0xd8000000019062ed0000b98b0cb27659;
        const A3: u128 = 0x2400000000215d941;

        let easy = self.frobenius6() * self.inverse();
        let g = easy * easy.frobenius2();
        let gp = g.frobenius();
        let gp2 = g.frobenius2();
        // The easy part lies in the norm-one subgroup over Fp6, so
        // the p^6 Frobenius gives the inverse without another field inversion.
        let a = g.pow_public::<A3>().frobenius6();
        let b = a * a.frobenius();
        let c = (gp2 * gp.square() * b).pow_public::<A2>();
        Gt(gp2.frobenius() * c * a * b * (gp * g).pow_public::<9>() * g.square().square())
    }
}

/// Elements of the target subgroup are constructed only by the final
/// exponentiation, identity, multiplication and scalar exponentiation.
#[derive(Clone, Copy)]
pub(crate) struct Gt(Fp12);

impl ConstantTimeEq for Gt {
    fn ct_eq(&self, rhs: &Self) -> Choice {
        let a = &self.0;
        let b = &rhs.0;
        a.c0.ct_eq(&b.c0) & a.c1.ct_eq(&b.c1) & a.c2.ct_eq(&b.c2)
    }
}

impl Eq for Gt {}

impl PartialEq for Gt {
    fn eq(&self, rhs: &Self) -> bool {
        bool::from(self.ct_eq(rhs))
    }
}

impl Mul for Gt {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        Self(self.0 * rhs.0)
    }
}

impl Gt {
    pub(crate) fn one() -> Self {
        Self(Fp12::ONE)
    }

    pub(crate) fn pow(self, exponent: Fr) -> Self {
        let scalar = Zeroizing::new(exponent.to_slice());
        // Four-bit fixed windows. Select through the whole table, including
        // zero digits. KEX bases may be secret, so wipe the table on exit.
        let mut powers = Zeroizing::new([Fp12::ONE; 16]);
        let mut next = self.0;
        for slot in powers.iter_mut().skip(1) {
            *slot = next;
            next = next * self.0;
        }
        let mut acc = Zeroizing::new(Fp12::ONE);
        for byte in scalar.iter() {
            for digit in [byte >> 4, byte & 15] {
                for _ in 0..4 {
                    *acc = acc.square();
                }
                let mut factor = Fp12::ONE;
                for (i, power) in (0u8..).zip(powers.iter()).skip(1) {
                    factor.conditional_assign(power, digit.ct_eq(&i));
                }
                *acc = *acc * factor;
            }
        }
        Self(*acc)
    }

    pub(crate) fn to_slice(self) -> [u8; 384] {
        // High coefficient first at each level, including Fp2::to_bytes.
        let Fp12 {
            c0: Fp4(a, b),
            c1: Fp4(c, d),
            c2: Fp4(e, f),
        } = self.0;
        let mut bytes = [0; 384];
        for (chunk, coeff) in bytes
            .as_chunks_mut::<64>()
            .0
            .iter_mut()
            .zip([f, e, d, c, b, a])
        {
            *chunk = coeff.to_bytes();
        }
        bytes
    }
}

/// Miller numerator a0 + a1 v + a4 w²; its denominator is b1 v.
struct Line {
    constant: Fp4,
    quadratic: Fp2,
    zero_denominator: Choice,
}

impl Line {
    fn new(a0: Fp2, b1: Fp2, y: Fp, a4: Fp2) -> Self {
        Self {
            constant: Fp4(a0, -b1.scale(y)),
            quadratic: a4,
            zero_denominator: b1.ct_eq(&Fp2::ZERO),
        }
    }

    fn tangent(t: G2, (x, y): (Fp, Fp)) -> Self {
        let z2 = t.z.square();
        let xx = t.x.square();
        let slope = (xx.double() + xx).half();
        let b1 = z2 * t.z * t.y;
        let a0 = t.y.square() - slope * t.x;
        let a4 = (slope * z2).scale(x);
        Self::new(a0, b1, y, a4)
    }

    fn chord(t: G2, q: G2, (x, y): (Fp, Fp)) -> Self {
        let qz2 = q.z.square();
        let qz3 = qz2 * q.z;
        let tz2 = t.z.square();
        let dx = (qz2 * t.x - tz2 * q.x) * t.z * q.z;
        let dy = qz3 * t.y - tz2 * t.z * q.y;
        let b1 = dx * qz3;
        let a0 = dx * q.y - dy * q.x * q.z;
        let a4 = (qz3 * dy).scale(x);
        Self::new(a0, b1, y, a4)
    }

    fn multiply(&self, f: Fp12) -> Fp12 {
        // The w coefficient vanishes and the w² coefficient is in Fp2.
        // Thus only three products use full Fp4 multiplication.
        Fp12 {
            c0: f.c0 * self.constant + f.c1.scale(self.quadratic).mul_v(),
            c1: f.c1 * self.constant + f.c2.scale(self.quadratic).mul_v(),
            c2: f.c2 * self.constant + f.c0.scale(self.quadratic),
        }
    }
}

/// R-ate Miller loop. The signed digits below are public curve parameters
/// (2 denotes -1), in the same order as SM9PureMath.MILLER_ABITS.
pub(crate) fn pairing(p: G1, q: G2) -> Gt {
    const DIGITS: &[u8] = b"00100000000000000000000000000000000000010000101100020200101000020";
    let xy = p.affine();
    let mut t = q;
    let mut f = Zeroizing::new(Fp12::ONE);
    let mut identity = Choice::from(u8::from(p.is_zero() | q.is_zero()));

    // Denominator elimination: every Miller denominator is in Fp4. For
    // nonzero denominators the easy final exponent kills the entire product,
    // since (p^6 - 1)(p² + 1) = (p^4 - 1)(p^4 + p² + 1). Retain the Java
    // implementation's identity result on a zero denominator.
    for digit in DIGITS {
        let tangent = Line::tangent(t, xy);
        identity |= tangent.zero_denominator;
        *f = tangent.multiply(f.square());
        t = t.double();
        let addend = match digit {
            b'1' => q,
            b'2' => -q,
            _ => continue,
        };
        let line = Line::chord(t, addend, xy);
        identity |= line.zero_denominator;
        *f = line.multiply(*f);
        t = t + addend;
    }

    let q1 = q.pi1();
    let first = Line::chord(t, q1, xy);
    let second = Line::chord(t + q1, q.neg_pi2(), xy);
    identity |= first.zero_denominator | second.zero_denominator;
    *f = second.multiply(first.multiply(*f));
    *f = Fp12::conditional_select(&f, &Fp12::ONE, identity);
    f.final_exponent()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn generator_pairing_matches_java_coefficient_order() {
        // Project fixture generated by SM9PureMath.pairing(P2, P1).toBytes().
        const EXPECTED: [u8; 384] = hex!(
            "256943fbdb2bf87ab91ae7fbeaff14e146cf7e2279b9d155d13461e09b22f523"
            "0167b0280051495c6af1ec23ba2cd2ff1cdcdeca461a5ab0b5449e9091308310"
            "5e7addaddf7fbfe16291b4e89af50b8217ddc47ba3cba833c6e77c3fb027685e"
            "79d0c8337072c93fef482bb055f44d6247ccac8e8e12525854b3566236337ebe"
            "082cde173022da8cd09b28a2d80a8cee53894436a52007f978dc37f36116d39b"
            "3fa7ed741eaed99a58f53e3df82df7ccd3407bcc7b1d44a9441920ced5fb824f"
            "7fc6eb2aa771d99c9234fddd31752edfd60723e05a4ebfdeb5c33fbd47e0cf06"
            "6fa6b6fa6dd6b6d3b19a959a110e748154eef796dc0fc2dd766ea414de786968"
            "8ffe1c0e9de45fd0fed790ac26be91f6b3f0a49c084fe29a3fb6ed288ad7994d"
            "1664a1366beb3196f0443e15f5f9042a947354a5678430d45ba031cff06db927"
            "7f7c6d52b475e6aaa827fdc5b4175ac6929320f782d998f86b6b57cda42a0426"
            "36a699de7c136f78eee2dbac4ca9727bff0cee02ee920f5822e65ea170aa9669"
        );
        assert_eq!(pairing(G1::one(), G2::one()).to_slice(), EXPECTED);
    }

    #[test]
    fn pairing_respects_both_groups_and_scalar_encoding() {
        let p = G1::one();
        let q = G2::one();
        let g = pairing(p, q);
        assert!(g != Gt::one());
        assert!(pairing(G1::zero(), q) == Gt::one());
        assert!(pairing(p, G2::zero()) == Gt::one());
        assert!(g.pow(Fr::zero()) == Gt::one());
        assert!(g.pow(Fr::one()) == g);
        assert!(g.pow(Fr::one() + Fr::one()) == g * g);
        assert!(pairing(p + p, q) == g * g);
        assert!(pairing(p, q + q) == g * g);
    }

    #[test]
    fn sparse_line_and_denominator_elimination_agree_with_full_products() {
        let g = pairing(G1::one(), G2::one()).0;
        let q = G2::one();
        let line = Line::tangent(q, G1::one().affine());
        let full = Fp12 {
            c0: line.constant,
            c1: Fp4::ZERO,
            c2: Fp4(line.quadratic, Fp2::ZERO),
        };
        let denominator = Fp12 {
            c0: Fp4(Fp2::ZERO, q.y * q.z.square() * q.z),
            c1: Fp4::ZERO,
            c2: Fp4::ZERO,
        };
        let sparse = line.multiply(g);
        assert!(Gt(sparse) == Gt(g * full));
        assert!(Gt(denominator * denominator.inverse()) == Gt::one());
        assert!(sparse.final_exponent() == (g * full * denominator.inverse()).final_exponent());
    }
}
