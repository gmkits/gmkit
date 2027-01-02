#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fmt;

/// Single failure for invalid ciphertexts, wrong credentials and malformed keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Identity, buffer length, DER encoding, or option combination is invalid.
    InvalidInput,
    /// Master or user key material is malformed, out of range, or lacks a secret key.
    InvalidKey,
    /// Signature, IBE MAC, PEM decryption, or key-confirmation verification failed.
    Authentication,
    /// Operating-system or WebAssembly host random source failed.
    Randomness,
    /// Streaming or key-exchange session was used out of order or after failure.
    State,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidInput => "invalid SM9 argument",
            Self::InvalidKey => "invalid or unavailable SM9 key",
            Self::Authentication => "invalid SM9 protected data",
            Self::Randomness => "SM9 random source unavailable",
            Self::State => "unexpected SM9 session state",
        })
    }
}

impl std::error::Error for Error {}

/// Crate result alias returning [`Error`].
pub type Result<T> = std::result::Result<T, Error>;
/// Maximum key length (in bytes) produced by SM9 KEM or key exchange.
pub const MAX_DERIVED_KEY_BYTES: usize = 1024;
/// Maximum plaintext size (16 MiB) accepted by single-message SM9 IBE encryption.
pub const MAX_SINGLE_IBE_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum DER ciphertext size accepted by single-message SM9 IBE decryption.
pub const MAX_SINGLE_IBE_CIPHERTEXT_BYTES: usize = MAX_SINGLE_IBE_PLAINTEXT_BYTES + 149;

mod codec;
mod keys;
mod math;
mod primitives;
mod protocol;
use codec::{der, points};
use primitives::{random, secret};

pub use keys::{EncMaster, EncUser, SignMaster, SignUser};
pub use points::{kem_from_der, kem_to_der, transcode_g1, transcode_g2};
pub use protocol::ibe::{DecryptOptions, EncryptOptions, MacMode, MacPolicy, Scheme};
pub use protocol::kem::KemEncapsulation;
pub use protocol::kex::KexSession;
pub use protocol::signature::SignContext;
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub use random::install_host_random;

/// Emit only published test-vector bytes after the matching assertions.
#[cfg(test)]
fn observed(id: &str, outcome: &str, parts: &[&[u8]]) {
    use std::fmt::Write;
    let mut hex = String::new();
    for part in parts {
        for byte in *part {
            let _ = write!(hex, "{byte:02x}");
        }
    }
    println!("SM9CASE {id} {outcome} {hex}");
}
