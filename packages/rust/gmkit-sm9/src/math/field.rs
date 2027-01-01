//! SM9 parameters from GB/T 38635.2-2020, Annex A. Distinct Montgomery
//! types prevent mixing base-field coordinates and scalars.
use core::ops::{Add, Mul, Neg, Sub};
use crypto_bigint::{NonZero, U256, U320, const_monty_params, modular::ConstMontyForm};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroizing;

const_monty_params!(
    Base,
    U256,
    "b640000002a3a6f1d603ab4ff58ec74521f2934b1a7aeedbe56f9b27e351457d"
);
const_monty_params!(
    Order,
    U256,
    "b640000002a3a6f1d603ab4ff58ec74449f2934b18ea8beee56ee19cd69ecf25"
);
type BaseField = ConstMontyForm<Base, { U256::LIMBS }>;
type ScalarField = ConstMontyForm<Order, { U256::LIMBS }>;
pub(super) const N: U256 = ScalarField::MODULUS.get_copy();
pub(super) const P: U256 = BaseField::MODULUS.get_copy();

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fp(BaseField);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Fr(ScalarField);

macro_rules! field_ops {
    ($t:ty) => {
        impl Add for $t {
            type Output = Self;
            #[inline]
            fn add(self, b: Self) -> Self {
                Self(self.0 + b.0)
            }
        }
        impl Sub for $t {
            type Output = Self;
            #[inline]
            fn sub(self, b: Self) -> Self {
                Self(self.0 - b.0)
            }
        }
        impl Mul for $t {
            type Output = Self;
            #[inline]
            fn mul(self, b: Self) -> Self {
                Self(self.0 * b.0)
            }
        }
        impl Neg for $t {
            type Output = Self;
            #[inline]
            fn neg(self) -> Self {
                Self(-self.0)
            }
        }
        impl ConstantTimeEq for $t {
            #[inline]
            fn ct_eq(&self, b: &Self) -> Choice {
                self.0.ct_eq(&b.0)
            }
        }
        impl ConditionallySelectable for $t {
            #[inline]
            fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                Self(ConditionallySelectable::conditional_select(
                    &a.0, &b.0, choice,
                ))
            }
        }
    };
}
field_ops!(Fp);
field_ops!(Fr);

impl Fr {
    pub(crate) const fn zero() -> Self {
        Self(ScalarField::ZERO)
    }
    #[cfg(test)]
    pub(crate) const fn one() -> Self {
        Self(ScalarField::ONE)
    }
    pub(crate) fn is_zero(self) -> bool {
        self.ct_eq(&Self::zero()).into()
    }
    pub(crate) fn inverse(self) -> Option<Self> {
        self.0.invert().into_option().map(Self)
    }

    pub(crate) fn from_slice(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 32] = bytes.try_into().ok()?;
        let x = Zeroizing::new(U256::from_be_slice(bytes));
        bool::from(x.ct_lt(&N)).then(|| Self(ScalarField::new(&x)))
    }

    pub(crate) fn to_slice(self) -> [u8; 32] {
        self.0.retrieve().to_be_bytes().into()
    }

    /// H1 and H2 reduce exactly 320 bits modulo N-1, then add one.
    pub(crate) fn from_hash(bytes: &[u8]) -> Option<Self> {
        const RANGE: NonZero<U256> = NonZero::<U256>::new_unwrap(N.wrapping_sub(&U256::ONE));
        let bytes: &[u8; 40] = bytes.try_into().ok()?;
        let wide = Zeroizing::new(U320::from_be_slice(bytes));
        let x = Zeroizing::new(wide.rem(&RANGE));
        Some(Self(ScalarField::new(&x) + ScalarField::ONE))
    }
}

impl Fp {
    pub(super) const ZERO: Self = Self(BaseField::ZERO);
    pub(super) const ONE: Self = Self(BaseField::ONE);
    pub(super) const FIVE: Self = Self(BaseField::new(&U256::from_u8(5)));
    pub(super) const fn from_hex(s: &str) -> Self {
        Self(BaseField::new(&U256::from_be_hex(s)))
    }
    #[inline]
    pub(super) fn square(self) -> Self {
        Self(self.0.square())
    }
    #[inline]
    pub(super) fn double(self) -> Self {
        Self(self.0.double())
    }
    #[inline]
    pub(super) fn half(self) -> Self {
        Self(self.0.div_by_2())
    }
    pub(super) fn inverse(self) -> Self {
        Self(self.0.invert().unwrap_or(BaseField::ZERO))
    }

    /// Atkin square root for p = 5 mod 8, as in SM9PureMath.fpSqrt.
    pub(super) fn sqrt(self) -> Option<Self> {
        const EXP: U256 = P.wrapping_sub(&U256::from_u8(5)).shr_vartime(3);
        let twice = self.double();
        let v = Self(twice.0.pow(&EXP));
        let y = self * v * (twice * v.square() - Self::ONE);
        (y.square() == self).then_some(y)
    }

    pub(super) fn odd(self) -> bool {
        self.0.retrieve().is_odd().into()
    }
    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; 32] = bytes.try_into().ok()?;
        let x = U256::from_be_slice(bytes);
        bool::from(x.ct_lt(&P)).then(|| Self(BaseField::new(&x)))
    }
    pub(super) fn to_bytes(self) -> [u8; 32] {
        self.0.retrieve().to_be_bytes().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_field_boundaries() {
        assert!(Fr::from_slice(N.to_be_bytes().as_ref()).is_none());
        assert!(Fp::from_bytes(P.to_be_bytes().as_ref()).is_none());
        assert!(Fr::from_slice(P.to_be_bytes().as_ref()).is_none());
        assert!(Fp::from_bytes(N.to_be_bytes().as_ref()).is_some());
        assert!(Fr::from_slice(&[1; 31]).is_none());
        assert!(Fr::from_hash(&[0; 40]) == Some(Fr::one()));
        assert!(Fr::zero().inverse().is_none());
        let max = -Fr::one();
        assert!(Fr::from_slice(&max.to_slice()) == Some(max));
        assert!((max + Fr::one()).is_zero());
        assert!(Fp::ZERO.sqrt() == Some(Fp::ZERO));
        assert!(Fp::FIVE * Fp::FIVE.inverse() == Fp::ONE);
    }
}
