//! SM4 with detached authentication tags and the same mode names as GMKit Java.
//!
//! Prefer GCM or CCM with a fresh, unique nonce for each message under a key.
//! The other five modes provide no integrity protection. The Java-compatible
//! default (ECB with PKCS#7) is provided for existing protocols.
//!
//! ```
//! use gmkit::sm4::{self, Options};
//! # fn example() -> gmkit::Result<()> {
//! let key = sm4::generate_key()?;
//! let nonce = sm4::generate_nonce()?;
//! let options = Options::gcm(&nonce, b"record-header");
//! let encrypted = sm4::encrypt(&*key, b"hello", options)?;
//! let clear = sm4::decrypt(&*key, &encrypted.ciphertext, encrypted.tag.as_deref(), options)?;
//! assert_eq!(clear, b"hello");
//! # Ok(()) }
//! # example().unwrap();
//! ```

mod aead;
mod classic;
#[cfg(test)]
mod tests;

use crate::{Error, Result, fill_random};
use zeroize::Zeroizing;

/// SM4 uses a 128-bit key.
pub const KEY_SIZE: usize = 16;
/// SM4 operates on 128-bit blocks.
pub const BLOCK_SIZE: usize = 16;

/// Supported SM4 modes. CFB uses full-block feedback. CTR uses a big-endian counter.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Mode {
    /// Electronic Codebook mode (unauthenticated; avoid for multi-block data).
    #[default]
    Ecb,
    /// Cipher Block Chaining mode with 16-byte IV.
    Cbc,
    /// Counter stream mode with 16-byte initial counter block.
    Ctr,
    /// Full-block (128-bit) Cipher Feedback mode with 16-byte IV.
    Cfb,
    /// Output Feedback stream mode with 16-byte IV.
    Ofb,
    /// Galois/Counter authenticated encryption mode (12–16 byte nonce).
    Gcm,
    /// Counter with CBC-MAC authenticated encryption mode (7–13 byte nonce).
    Ccm,
}

/// Padding applies to ECB and CBC only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Padding {
    /// Standard PKCS#7 block padding (1–16 bytes).
    #[default]
    Pkcs7,
    /// Require block-aligned input.
    None,
    /// Removes all trailing zero bytes on decryption. This is lossy for binary data.
    Zero,
}

/// All sizes are in bytes. The receiver must agree on the mode and tag length in
/// advance. The tag supplied to decryption never selects the tag length.
#[derive(Clone, Copy, Default)]
pub struct Options<'a> {
    /// Cipher mode of operation.
    pub mode: Mode,
    /// Block padding rule (used only by [`Mode::Ecb`] and [`Mode::Cbc`]).
    pub padding: Padding,
    /// Empty for ECB, 16 bytes for CBC/CTR/CFB/OFB, 12–16 for GCM or 7–13 for CCM.
    pub iv: &'a [u8],
    /// Associated data for GCM or CCM.
    pub aad: &'a [u8],
    /// Defaults to 16 for GCM and CCM. GCM accepts 12–16, CCM even lengths 4–16.
    pub tag_len: Option<usize>,
}

impl<'a> Options<'a> {
    /// GCM with a 16-byte authentication tag.
    pub fn gcm(nonce: &'a [u8], aad: &'a [u8]) -> Self {
        Self {
            mode: Mode::Gcm,
            padding: Padding::None,
            iv: nonce,
            aad,
            tag_len: None,
        }
    }

    /// CCM with a 16-byte authentication tag.
    pub fn ccm(nonce: &'a [u8], aad: &'a [u8]) -> Self {
        Self {
            mode: Mode::Ccm,
            ..Self::gcm(nonce, aad)
        }
    }
}

/// GMKit Java's SM4CipherResult wire representation. The tag is never appended.
#[derive(Debug, Eq, PartialEq)]
pub struct Ciphertext {
    /// Encrypted payload bytes (excluding any AEAD authentication tag).
    pub ciphertext: Vec<u8>,
    /// Detached authentication tag for [`Mode::Gcm`] and [`Mode::Ccm`], or `None` for non-AEAD modes.
    pub tag: Option<Vec<u8>>,
}

/// Generate a key with the native OS or installed WebAssembly host random source.
pub fn generate_key() -> Result<Zeroizing<[u8; KEY_SIZE]>> {
    let mut key = Zeroizing::new([0; KEY_SIZE]);
    fill_random(&mut *key)?;
    Ok(key)
}

/// Generate a random 96-bit nonce for GCM or CCM. Never reuse it with the same key.
/// Protocols that enforce uniqueness with a counter should supply their own nonce.
pub fn generate_nonce() -> Result<[u8; 12]> {
    let mut nonce = [0; 12];
    fill_random(&mut nonce)?;
    Ok(nonce)
}

/// Encrypt a message. Pass the same options to [decrypt].
pub fn encrypt(key: &[u8], plaintext: &[u8], options: Options<'_>) -> Result<Ciphertext> {
    let key = key.try_into().map_err(|_| Error::InvalidKey)?;
    match options.mode {
        Mode::Gcm | Mode::Ccm => aead::encrypt(key, plaintext, options),
        _ => Ok(Ciphertext {
            ciphertext: classic::process(key, plaintext, options, false)?,
            tag: None,
        }),
    }
}

/// Decrypt a message. GCM and CCM require a separate tag and release no
/// plaintext on authentication failure. All other modes require `tag = None`.
pub fn decrypt(
    key: &[u8],
    ciphertext: &[u8],
    tag: Option<&[u8]>,
    options: Options<'_>,
) -> Result<Vec<u8>> {
    let key = key.try_into().map_err(|_| Error::InvalidKey)?;
    match options.mode {
        Mode::Gcm | Mode::Ccm => {
            aead::decrypt(key, ciphertext, tag.ok_or(Error::InvalidTag)?, options)
        }
        _ if tag.is_some() => Err(Error::InvalidTag),
        _ => classic::process(key, ciphertext, options, true),
    }
}
