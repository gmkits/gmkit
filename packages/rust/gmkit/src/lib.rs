#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod device;
#[cfg(all(feature = "sm2", feature = "sm4"))]
pub mod hybrid;
#[cfg(feature = "sm2")]
pub mod sm2;
#[cfg(feature = "sm3")]
pub mod sm3;
#[cfg(feature = "sm4")]
pub mod sm4;
#[cfg(feature = "zuc")]
pub mod zuc;
#[cfg(feature = "sm9")]
pub use gmkit_sm9 as sm9;

/// Unified error returned by GMKit cryptographic primitives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Key length, scalar range, or format is invalid.
    InvalidKey,
    /// Input parameter or option combination is invalid.
    InvalidInput,
    /// Buffer, plaintext, ciphertext, or derived output length is out of bounds.
    InvalidLength,
    /// Initialization vector or nonce length is invalid for the selected mode.
    InvalidIv,
    /// Authentication tag length is invalid for the selected AEAD profile.
    InvalidTag,
    /// MAC, AEAD tag, C3 digest, or key-confirmation check failed.
    AuthenticationFailed,
    /// Block-cipher padding is malformed or input is not block-aligned.
    InvalidPadding,
    /// Cryptographically secure random source failed or is not configured.
    RandomUnavailable,
    /// ASN.1 DER, PEM, or SEC1 encoding could not be parsed or serialized.
    InvalidEncoding,
    /// Digital signature encoding or scalar range is invalid.
    InvalidSignature,
    /// Elliptic-curve point is malformed, off-curve, or the point at infinity.
    InvalidPoint,
    /// User identity length exceeds the 16-bit `ENTL` bit-length limit (`>= 8192` bytes).
    InvalidIdentity,
    /// Stateful session or context was used out of order or after failure.
    InvalidState,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GMKit: {self:?}")
    }
}

impl std::error::Error for Error {}

/// Crate result alias returning [`Error`].
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(any(feature = "sm2", feature = "sm4"))]
mod random;
#[cfg(any(feature = "sm2", feature = "sm4"))]
pub(crate) use random::fill_random;
#[cfg(all(
    any(feature = "sm2", feature = "sm4"),
    target_family = "wasm",
    target_os = "unknown"
))]
pub use random::install_host_random;
