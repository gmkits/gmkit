//! Keep sensitive intermediate values in drop-guarded slots. sm9_core takes
//! many arguments by value. Clearing our slots cannot cover copies made by
//! callees, the compiler, or temporaries inside arithmetic expressions.
use sm9_core::{Fr, G1, G2, Group, Gt};
use zeroize::{DefaultIsZeroes, Zeroizing};

#[derive(Clone, Copy)]
pub(crate) struct Slot<T> {
    pub(crate) value: T,
}

// A valid, public group identity is the overwrite value for each type.
// In particular the identity in the multiplicative target group is one.
macro_rules! clear_with {
    ($ty:ty, $identity:expr) => {
        impl Default for Slot<$ty> {
            fn default() -> Self {
                Self { value: $identity }
            }
        }

        impl DefaultIsZeroes for Slot<$ty> {}
    };
}

clear_with!(Fr, Fr::zero());
clear_with!(G1, G1::zero());
clear_with!(G2, G2::zero());
clear_with!(Gt, Gt::one());

pub(crate) fn guard<T>(value: T) -> Zeroizing<Slot<T>>
where
    Slot<T>: DefaultIsZeroes,
{
    Zeroizing::new(Slot { value })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroize;

    #[test]
    fn slots_reset_to_public_identities() {
        let mut scalar = guard(Fr::one());
        let mut first = guard(G1::one());
        let mut second = guard(G2::one());
        let mut pair = guard(sm9_core::fast_pairing(first.value, second.value));
        scalar.zeroize();
        first.zeroize();
        second.zeroize();
        pair.zeroize();
        assert!(scalar.value.is_zero());
        assert!(first.value.is_zero());
        assert!(second.value.is_zero());
        assert_eq!(pair.value, Gt::one());
    }
}
