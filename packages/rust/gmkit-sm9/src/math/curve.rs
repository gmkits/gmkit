//! SM9 G1 and twist G2. Jacobian coordinates agree with SM9PureMath
//! and the Miller line evaluations in pairing.rs.
use super::{
    Fp, Fp2, Fr,
    field::{N, P},
};
use core::ops::{Add, Mul, Neg, Sub};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{DefaultIsZeroes, Zeroizing};

pub(crate) trait Coordinate:
    Copy
    + Eq
    + Add<Output = Self>
    + Mul<Output = Self>
    + Sub<Output = Self>
    + Neg<Output = Self>
    + ConditionallySelectable
    + ConstantTimeEq
{
    const ZERO: Self;
    const ONE: Self;
    fn square(self) -> Self;
    fn double(self) -> Self;
    fn inverse(self) -> Self;
}

macro_rules! coordinate {
    ($ty:ty) => {
        impl Coordinate for $ty {
            const ZERO: Self = Self::ZERO;
            const ONE: Self = Self::ONE;
            #[inline]
            fn square(self) -> Self {
                self.square()
            }
            #[inline]
            fn double(self) -> Self {
                self.double()
            }
            fn inverse(self) -> Self {
                self.inverse()
            }
        }
    };
}
coordinate!(Fp);
coordinate!(Fp2);

#[derive(Clone, Copy)]
pub(crate) struct Point<T> {
    pub(super) x: T,
    pub(super) y: T,
    pub(super) z: T,
}
pub(crate) type G1 = Point<Fp>;
pub(crate) type G2 = Point<Fp2>;

impl<T: Coordinate> Default for Point<T> {
    fn default() -> Self {
        Self::zero()
    }
}
impl<T: Coordinate> DefaultIsZeroes for Point<T> {}

impl<T: Coordinate> ConditionallySelectable for Point<T> {
    fn conditional_select(a: &Self, b: &Self, c: Choice) -> Self {
        Self {
            x: T::conditional_select(&a.x, &b.x, c),
            y: T::conditional_select(&a.y, &b.y, c),
            z: T::conditional_select(&a.z, &b.z, c),
        }
    }
}

impl<T: Coordinate> PartialEq for Point<T> {
    fn eq(&self, other: &Self) -> bool {
        let a = self.z.square();
        let b = other.z.square();
        let x = (self.x * b).ct_eq(&(other.x * a));
        let y = (self.y * b * other.z).ct_eq(&(other.y * a * self.z));
        bool::from(x & y & self.z.ct_eq(&T::ZERO).ct_eq(&other.z.ct_eq(&T::ZERO)))
    }
}
impl<T: Coordinate> Eq for Point<T> {}

impl<T: Coordinate> Point<T> {
    pub(crate) const fn zero() -> Self {
        Self {
            x: T::ONE,
            y: T::ONE,
            z: T::ZERO,
        }
    }
    const fn new(x: T, y: T) -> Self {
        Self { x, y, z: T::ONE }
    }
    pub(crate) fn is_zero(self) -> bool {
        self.z.ct_eq(&T::ZERO).into()
    }
    pub(super) fn affine(self) -> (T, T) {
        let inv = self.z.inverse();
        let z2 = inv.square();
        (self.x * z2, self.y * z2 * inv)
    }

    // Jacobian doubling for short Weierstrass a=0, EFD dbl-2009-l.
    pub(super) fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = b.square();
        let d = ((self.x + b).square() - a - c).double();
        let e = a.double() + a;
        let x = e.square() - d.double();
        let y = e * (d - x) - c.double().double().double();
        Self {
            x,
            y,
            z: (self.y * self.z).double(),
        }
    }

    #[inline]
    fn select_digit(table: &[Self; 16], digit: u8) -> Self {
        let mut selected = Self::zero();
        for (i, entry) in (0u8..).zip(table.iter()).skip(1) {
            selected.conditional_assign(entry, digit.ct_eq(&i));
        }
        selected
    }

    // Four-bit fixed windows. The digit is never used as an array address.
    fn scale(self, bytes: &[u8; 32]) -> Self {
        let mut table = Zeroizing::new([Self::zero(); 16]);
        let mut multiple = self;
        for entry in table.iter_mut().skip(1) {
            *entry = multiple;
            multiple = multiple + self;
        }
        let mut q = Zeroizing::new(Self::zero());
        for byte in bytes {
            for digit in [byte >> 4, byte & 15] {
                for _ in 0..4 {
                    *q = q.double();
                }
                *q = *q + Self::select_digit(&table, digit);
            }
        }
        *q
    }
}

impl<T: Coordinate> Neg for Point<T> {
    type Output = Self;
    fn neg(self) -> Self {
        Self { y: -self.y, ..self }
    }
}
impl<T: Coordinate> Mul<Fr> for Point<T> {
    type Output = Self;
    fn mul(self, k: Fr) -> Self {
        self.scale(&Zeroizing::new(k.to_slice()))
    }
}

impl<T: Coordinate> Add for Point<T> {
    type Output = Self;
    fn add(self, b: Self) -> Self {
        // Full Jacobian addition. Select the exceptional cases (equal,
        // opposite or identity) without branching on point coordinates.
        let l = self.z.square();
        let r = b.z.square();
        let u = self.x * r;
        let v = self.y * r * b.z;
        let h = b.x * l - u;
        let s = b.y * l * self.z - v;
        let h2 = h.square();
        let h3 = h * h2;
        let w = u * h2;
        let x = s.square() - h3 - w.double();
        let y = s * (w - x) - v * h3;
        let mut out = Self {
            x,
            y,
            z: h * self.z * b.z,
        };
        let same = h.ct_eq(&T::ZERO);
        out.conditional_assign(&Self::zero(), same);
        out.conditional_assign(&self.double(), same & s.ct_eq(&T::ZERO));
        out.conditional_assign(&self, b.z.ct_eq(&T::ZERO));
        out.conditional_assign(&b, self.z.ct_eq(&T::ZERO));
        out
    }
}

// Fixed-base comb, four teeth eight bits apart. Each row covers four
// consecutive scalar bytes. The tables hold only public generator multiples
// and are shared across all identities. Allocation is lazy and bounded.
struct Comb<T>(Box<[[Point<T>; 16]]>);
impl<T: Coordinate> Comb<T> {
    fn new(mut power: Point<T>) -> Self {
        let mut rows = Vec::with_capacity(8);
        for _ in 0..8 {
            let mut row = [Point::zero(); 16];
            for n in [1, 2, 4, 8] {
                let (prev, next) = row.split_at_mut(n);
                for (dest, base) in next.iter_mut().zip(prev) {
                    *dest = *base + power;
                }
                for _ in 0..8 {
                    power = power.double();
                }
            }
            rows.push(row);
        }
        Self(rows.into_boxed_slice())
    }
    fn multiply(&self, k: Fr) -> Point<T> {
        let bytes = Zeroizing::new(k.to_slice());
        let mut q = Zeroizing::new(Point::zero());
        for bit in (0..8).rev() {
            *q = q.double();
            for (row, chunk) in self.0.iter().zip(bytes.rchunks_exact(4)) {
                let digit = chunk
                    .iter()
                    .fold(0u8, |v, byte| (v << 1) | ((byte >> bit) & 1));
                *q = *q + Point::select_digit(row, digit);
            }
        }
        *q
    }
}
impl G1 {
    pub(crate) fn generator_mul(k: Fr) -> Self {
        static TABLE: std::sync::OnceLock<Comb<Fp>> = std::sync::OnceLock::new();
        TABLE.get_or_init(|| Comb::new(Self::one())).multiply(k)
    }

    pub(crate) const fn one() -> Self {
        Self::new(
            Fp::from_hex("93de051d62bf718ff5ed0704487d01d6e1e4086909dc3280e8c4e4817c66dddd"),
            Fp::from_hex("21fe8dda4f21e607631065125c395bbc1c1c00cbfa6024350c464cd70a3ea616"),
        )
    }
    pub(crate) fn to_slice(self) -> [u8; 64] {
        let (x, y) = self.affine();
        let mut out = [0; 64];
        let (a, b) = out.split_at_mut(32);
        a.copy_from_slice(&x.to_bytes());
        b.copy_from_slice(&y.to_bytes());
        out
    }
    fn in_subgroup(self) -> bool {
        true
    } // G1 has cofactor one.
}
impl G2 {
    pub(crate) fn generator_mul(k: Fr) -> Self {
        static TABLE: std::sync::OnceLock<Comb<Fp2>> = std::sync::OnceLock::new();
        TABLE.get_or_init(|| Comb::new(Self::one())).multiply(k)
    }

    pub(crate) const fn one() -> Self {
        Self::new(
            Fp2(
                Fp::from_hex("3722755292130b08d2aab97fd34ec120ee265948d19c17abf9b7213baf82d65b"),
                Fp::from_hex("85aef3d078640c98597b6027b441a01ff1dd2c190f5e93c454806c11d8806141"),
            ),
            Fp2(
                Fp::from_hex("a7cf28d519be3da65f3170153d278ff247efba98a71a08116215bba5c999a7c7"),
                Fp::from_hex("17509b092e845c1266ba0d262cbee6ed0736a96fa347c8bd856dc76b84ebeb96"),
            ),
        )
    }

    pub(super) fn pi1(self) -> Self {
        Self {
            x: self.x.conjugate(),
            y: self.y.conjugate(),
            z: self.z.conjugate().scale(super::pairing::ALPHA1),
        }
    }
    pub(super) fn neg_pi2(self) -> Self {
        Self {
            x: self.x,
            y: -self.y,
            z: self.z.scale(super::pairing::ALPHA2),
        }
    }
    fn in_subgroup(self) -> bool {
        // Match Java checkedPoint: order N and Frobenius eigenvalue p mod N.
        self.scale(&N.to_be_bytes().into()).is_zero()
            && self.pi1() == self.scale(&P.wrapping_sub(&N).to_be_bytes().into())
    }
}

// Fixed-width SEC1 forms. In G2 the sign is the parity of the constant
// coefficient, even though the high coefficient is serialized first.
macro_rules! encoding {
    ($point:ty,$f:ty,$b:expr,$width:literal,$short:literal,$long:literal) => {
        impl $point {
            pub(crate) fn from_uncompressed(data: &[u8]) -> Option<Self> {
                let (4, xy) = data.split_first()? else {
                    return None;
                };
                let (xb, yb) = xy.split_at_checked($width)?;
                let x = <$f>::from_bytes(xb)?;
                let y = <$f>::from_bytes(yb)?;
                if y.square() != x.square() * x + $b {
                    return None;
                }
                let p = Self::new(x, y);
                p.in_subgroup().then_some(p)
            }
            pub(crate) fn from_compressed(data: &[u8]) -> Option<Self> {
                let (&tag, xb) = data.split_first()?;
                if !matches!(tag, 2 | 3) {
                    return None;
                }
                let x = <$f>::from_bytes(xb)?;
                let mut y = (x.square() * x + $b).sqrt()?;
                let odd = tag == 3;
                if odd != y.odd() {
                    y = -y;
                }
                let p = Self::new(x, y);
                (odd == y.odd() && p.in_subgroup()).then_some(p)
            }
            pub(crate) fn to_uncompressed(self) -> [u8; $long] {
                let mut out = [0; $long];
                let (tag, xy) = out.split_at_mut(1);
                tag.fill(4);
                let (xb, yb) = xy.split_at_mut($width);
                let (x, y) = self.affine();
                xb.copy_from_slice(&x.to_bytes());
                yb.copy_from_slice(&y.to_bytes());
                out
            }
            pub(crate) fn to_compressed(self) -> [u8; $short] {
                let (x, y) = self.affine();
                let mut out = [0; $short];
                let (tag, xb) = out.split_at_mut(1);
                tag.fill(2 | u8::from(y.odd()));
                xb.copy_from_slice(&x.to_bytes());
                out
            }
        }
    };
}
encoding!(G1, Fp, Fp::FIVE, 32, 33, 65);
encoding!(G2, Fp2, Fp2(Fp::ZERO, Fp::FIVE), 64, 65, 129);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generator_comb_matches_variable_base() {
        for k in [
            Fr::zero(),
            Fr::one(),
            -Fr::one(),
            Fr::from_hash(&[0xa5; 40]).unwrap_or(Fr::zero()),
        ] {
            assert!(G1::generator_mul(k) == G1::one() * k);
            assert!(G2::generator_mul(k) == G2::one() * k);
        }
    }

    #[test]
    fn jacobian_exceptional_cases_and_order() {
        macro_rules! check {
            ($p:expr) => {{
                let p = $p;
                let zero = p * Fr::zero();
                assert!(zero.is_zero());
                assert!(zero + p == p && p + zero == p);
                assert!((p + (-p)).is_zero());
                assert!(p.double() == p + p);
                assert!(p.double().double() == p + p + p + p);
                assert!(p.scale(&N.to_be_bytes().into()).is_zero());
                assert!(p * (-Fr::one()) == -p);
            }};
        }
        check!(G1::one());
        check!(G2::one());
    }
}
