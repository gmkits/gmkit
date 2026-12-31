//! SM9-specific arithmetic. Only this module knows the integer backend.
mod curve;
mod field;
mod fp2;
mod pairing;

pub(crate) use curve::{G1, G2};
use field::Fp;
pub(crate) use field::Fr;
use fp2::Fp2;
pub(crate) use pairing::{Gt, pairing};
