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
    InvalidInput,
    InvalidKey,
    Authentication,
    Randomness,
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

pub type Result<T> = std::result::Result<T, Error>;
pub const MAX_DERIVED_KEY_BYTES: usize = 1024;
pub const MAX_SINGLE_IBE_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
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
