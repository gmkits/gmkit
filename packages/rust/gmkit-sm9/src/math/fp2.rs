//! SM9 quadratic extension Fp[u] / (u² + 2). The constant term is stored
//! first internally, but SM9 serializes the coefficient of u first.
use super::Fp;
use core::ops::{Add, Mul, Neg, Sub};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

#[derive(Clone, Copy)]
pub(crate) struct Fp2(pub(crate) Fp, pub(crate) Fp);

impl ConditionallySelectable for Fp2 {
    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        Self(
            Fp::conditional_select(&a.0, &b.0, choice),
            Fp::conditional_select(&a.1, &b.1, choice),
        )
    }
}

impl ConstantTimeEq for Fp2 {
    fn ct_eq(&self, rhs: &Self) -> Choice {
        self.0.ct_eq(&rhs.0) & self.1.ct_eq(&rhs.1)
    }
}

impl PartialEq for Fp2 {
    fn eq(&self, rhs: &Self) -> bool {
        bool::from(self.ct_eq(rhs))
    }
}

impl Eq for Fp2 {}

impl Add for Fp2 {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self(self.0 + rhs.0, self.1 + rhs.1)
    }
}

impl Sub for Fp2 {
    type Output = Self;

    fn sub(self, rhs: Self) -> Self {
        Self(self.0 - rhs.0, self.1 - rhs.1)
    }
}

impl Neg for Fp2 {
    type Output = Self;

    fn neg(self) -> Self {
        Self(-self.0, -self.1)
    }
}

impl Mul for Fp2 {
    type Output = Self;

    fn mul(self, rhs: Self) -> Self {
        // Karatsuba reduces (a + bu)(c + du) to three base-field products.
        let ac = self.0 * rhs.0;
        let bd = self.1 * rhs.1;
        let cross = (self.0 + self.1) * (rhs.0 + rhs.1) - ac - bd;
        Self(ac - bd.double(), cross)
    }
}

impl Fp2 {
    pub(super) const ZERO: Self = Self(Fp::ZERO, Fp::ZERO);
    pub(super) const ONE: Self = Self(Fp::ONE, Fp::ZERO);

    pub(super) fn double(self) -> Self {
        Self(self.0.double(), self.1.double())
    }

    pub(super) fn half(self) -> Self {
        Self(self.0.half(), self.1.half())
    }

    pub(super) fn conjugate(self) -> Self {
        Self(self.0, -self.1)
    }

    pub(super) fn scale(self, k: Fp) -> Self {
        Self(self.0 * k, self.1 * k)
    }

    pub(super) fn mul_u(self) -> Self {
        Self(-self.1.double(), self.0)
    }

    pub(super) fn square(self) -> Self {
        // (a + b)(a - 2b) + ab = a² - 2b².
        let ab = self.0 * self.1;
        let real = (self.0 + self.1) * (self.0 - self.1.double()) + ab;
        Self(real, ab.double())
    }

    fn norm(self) -> Fp {
        self.0.square() + self.1.square().double()
    }

    pub(super) fn inverse(self) -> Self {
        // Fp::inverse maps zero to zero, including the zero norm case.
        self.conjugate().scale(self.norm().inverse())
    }

    /// Recover roots for public compressed-point decoding. Matches
    /// SM9PureMath.Fp2.sqrt and checks the resulting point coordinate.
    pub(super) fn sqrt(self) -> Option<Self> {
        let candidate = if self.1 == Fp::ZERO {
            if let Some(real) = self.0.sqrt() {
                Self(real, Fp::ZERO)
            } else {
                Self(Fp::ZERO, (-self.0.half()).sqrt()?)
            }
        } else {
            // If (x + yu)² = a + bu, then 2x² = a ± sqrt(a² + 2b²).
            let norm_root = self.norm().sqrt()?;
            let real = (self.0 + norm_root)
                .half()
                .sqrt()
                .or_else(|| (self.0 - norm_root).half().sqrt())?;
            Self(real, self.1 * real.double().inverse())
        };
        (candidate.square() == self).then_some(candidate)
    }

    pub(super) fn odd(self) -> bool {
        self.0.odd()
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 64] = bytes.try_into().ok()?;
        let (high, low) = bytes.split_at(32);
        Some(Self(Fp::from_bytes(low)?, Fp::from_bytes(high)?))
    }

    pub(super) fn to_bytes(self) -> [u8; 64] {
        let mut bytes = [0; 64];
        let (high, low) = bytes.split_at_mut(32);
        high.copy_from_slice(&self.1.to_bytes());
        low.copy_from_slice(&self.0.to_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quadratic_arithmetic_and_square_roots() {
        let u = Fp2(Fp::ZERO, Fp::ONE);
        assert!(u.square() == -Fp2::ONE.double());
        assert!(Fp2::ZERO.inverse() == Fp2::ZERO);
        assert!(Fp2::ZERO.sqrt() == Some(Fp2::ZERO));
        for a in [u, Fp2::ONE, Fp2(Fp::FIVE, Fp::ONE), Fp2(Fp::ONE, Fp::FIVE)] {
            assert!(a.square() == a * a);
            assert!(a.mul_u() == a * u);
            assert!(a * a.inverse() == Fp2::ONE);
            assert!(a.half().double() == a);
            assert!(
                a.square()
                    .sqrt()
                    .is_some_and(|root| root == a || root == -a)
            );
        }
    }

    #[test]
    fn wire_order_and_canonical_components() {
        let a = Fp2(Fp::ONE, Fp::FIVE);
        let bytes = a.to_bytes();
        let (high, low) = bytes.split_at(32);
        assert_eq!(high, Fp::FIVE.to_bytes());
        assert_eq!(low, Fp::ONE.to_bytes());
        assert!(Fp2::from_bytes(&bytes) == Some(a));
        assert!(Fp2::from_bytes(&[0; 63]).is_none());
        assert!(Fp2::from_bytes(&[0; 65]).is_none());
        let mut invalid = bytes;
        invalid.split_at_mut(32).0.fill(0xff);
        assert!(Fp2::from_bytes(&invalid).is_none());
        let mut invalid = bytes;
        invalid.split_at_mut(32).1.fill(0xff);
        assert!(Fp2::from_bytes(&invalid).is_none());
    }
}
