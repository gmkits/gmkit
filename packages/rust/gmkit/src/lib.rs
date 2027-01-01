//! Portable Guomi APIs. Algorithms are individually selectable Cargo features.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

#[cfg(feature = "sm3")]
pub mod sm3;
#[cfg(feature = "zuc")]
pub mod zuc;
#[cfg(feature = "sm9")]
pub use gmkit_sm9 as sm9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    InvalidKey,
    InvalidInput,
    InvalidLength,
    InvalidIv,
    InvalidTag,
    AuthenticationFailed,
    InvalidPadding,
    RandomUnavailable,
    InvalidEncoding,
    InvalidSignature,
    InvalidPoint,
    InvalidIdentity,
    InvalidState,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GMKit: {self:?}")
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
