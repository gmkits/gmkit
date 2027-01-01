//! SM2 keys, signatures, public-key encryption and authenticated key exchange.
//!
//! Byte-oriented operations use the same defaults as GMKit Java. Empty IDs
//! mean [`DEFAULT_USER_ID`]. Public keys use SEC1, signatures use explicit raw
//! or DER encodings, and new ciphertexts have an uncompressed C1 point.
//! The RustCrypto `sm2` crate supplies the curve arithmetic and SM2DSA/SM2PKE.

mod cipher;
pub mod exchange;
mod signature;

pub use cipher::{CipherMode, ciphertext_from_der, ciphertext_to_der};
pub use signature::{SignatureFormat, compute_e_without_z, signature_from_der, signature_to_der};

use crate::{Error, Result, fill_random};
use ::sm2::{
    elliptic_curve::{
        rand_core::{TryCryptoRng, TryRng},
        sec1::ToSec1Point,
    },
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding},
};
use zeroize::Zeroizing;

/// Java's default ID, also used for an empty input ID.
pub const DEFAULT_USER_ID: &[u8] = b"1234567812345678";

/// SM2 private scalar. Its RustCrypto storage is zeroized on drop.
/// Exported private key material is unencrypted. Protect it accordingly.
pub struct PrivateKey(::sm2::SecretKey);

/// Validated, non-identity public point on sm2p256v1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicKey(::sm2::PublicKey);

impl PrivateKey {
    /// Generate a key suitable for both SM2 signing and encryption.
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        for _ in 0..MAX_RANDOM_READS {
            fill_random(&mut bytes[..])?;
            if let Ok(key) = Self::from_bytes(&bytes[..])
                && key.can_sign()
            {
                return Ok(key);
            }
        }
        Err(Error::RandomUnavailable)
    }

    /// Import exactly 32 unsigned big-endian bytes. As in Java, n−1 may be
    /// imported for decryption but is never accepted for signing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 32 {
            return Err(Error::InvalidKey);
        }
        ::sm2::SecretKey::from_slice(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    fn can_sign(&self) -> bool {
        let scalar = Zeroizing::new(self.0.to_nonzero_scalar());
        **scalar != -::sm2::Scalar::ONE
    }

    /// Export the scalar in unsigned big-endian form.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    /// Derive the corresponding public key.
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.public_key())
    }

    /// Import an unencrypted PKCS#8 PrivateKeyInfo.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self> {
        ::sm2::SecretKey::from_pkcs8_der(der)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    /// Export an unencrypted PKCS#8 PrivateKeyInfo.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.0
            .to_pkcs8_der()
            .map(|doc| doc.to_bytes())
            .map_err(|_| Error::InvalidEncoding)
    }

    /// Import an unencrypted PKCS#8 PEM with the PRIVATE KEY label.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        ::sm2::SecretKey::from_pkcs8_pem(pem)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    /// Export an unencrypted PKCS#8 PEM with the PRIVATE KEY label.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        self.0
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| Error::InvalidEncoding)
    }
}

impl PublicKey {
    /// Import a 33-byte compressed or 65-byte uncompressed SEC1 point.
    pub fn from_sec1(bytes: &[u8]) -> Result<Self> {
        if !matches!(
            (bytes.first(), bytes.len()),
            (Some(2 | 3), 33) | (Some(4), 65)
        ) {
            return Err(Error::InvalidPoint);
        }
        ::sm2::PublicKey::from_sec1_bytes(bytes)
            .map(Self)
            .map_err(|_| Error::InvalidPoint)
    }

    /// Export a SEC1 point.
    pub fn to_sec1(&self, compressed: bool) -> Vec<u8> {
        self.0.to_sec1_point(compressed).as_bytes().to_vec()
    }

    /// Import a DER SubjectPublicKeyInfo.
    pub fn from_spki_der(der: &[u8]) -> Result<Self> {
        ::sm2::PublicKey::from_public_key_der(der)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    /// Export a DER SubjectPublicKeyInfo.
    pub fn to_spki_der(&self) -> Result<Vec<u8>> {
        self.0
            .to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|_| Error::InvalidEncoding)
    }

    /// Import a PEM SubjectPublicKeyInfo with the PUBLIC KEY label.
    pub fn from_spki_pem(pem: &str) -> Result<Self> {
        ::sm2::PublicKey::from_public_key_pem(pem)
            .map(Self)
            .map_err(|_| Error::InvalidKey)
    }

    /// Export a PEM SubjectPublicKeyInfo with the PUBLIC KEY label.
    pub fn to_spki_pem(&self) -> Result<String> {
        self.0
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| Error::InvalidEncoding)
    }
}

// Keep rejection sampling bounded even with a faulty Wasm host.
const MAX_RANDOM_READS: usize = 128;
struct RandomSource(usize);

impl RandomSource {
    fn new() -> Self {
        Self(MAX_RANDOM_READS)
    }
}

impl TryRng for RandomSource {
    type Error = Error;

    fn try_next_u32(&mut self) -> Result<u32> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, bytes: &mut [u8]) -> Result<()> {
        self.0 = self.0.checked_sub(1).ok_or(Error::RandomUnavailable)?;
        if fill_random(bytes).is_err() {
            self.0 = 0;
            return Err(Error::RandomUnavailable);
        }
        Ok(())
    }
}

impl TryCryptoRng for RandomSource {}

#[cfg(test)]
mod tests;
