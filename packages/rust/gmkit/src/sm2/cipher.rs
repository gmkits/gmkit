use super::{PrivateKey, PublicKey, RandomSource};
use crate::{Error, Result};
use ::sm2::{
    pkcs8::der::{Decode, Encode},
    pke::{Cipher, DecryptingKey, EncryptingKey, Mode},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Ordering of SM2 raw ciphertext components. DER always encodes X, Y, C3, C2.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CipherMode {
    /// Standard GM/T 0003.4 / GB/T 32918.4 layout `C1 || C3 || C2`.
    #[default]
    C1C3C2,
    /// Legacy compatibility layout `C1 || C2 || C3`.
    C1C2C3,
}

impl From<CipherMode> for Mode {
    fn from(mode: CipherMode) -> Self {
        match mode {
            CipherMode::C1C3C2 => Self::C1C3C2,
            CipherMode::C1C2C3 => Self::C1C2C3,
        }
    }
}

fn decode_raw(raw: &[u8], mode: CipherMode) -> Result<Cipher<'_>> {
    // Java accepts a historical X || Y form without the SEC1 point tag.
    // Prefer a valid prefixed point. A prefixless X may itself start with 04.
    if raw.len() > 65 + 32
        && raw[0] == 4
        && let Ok(cipher) = Cipher::from_slice(raw, mode.into())
    {
        return Ok(cipher);
    }
    if raw.len() <= 64 + 32 {
        return Err(Error::InvalidLength);
    }
    // Validate the fixed-size point before allocating for a prefixless input.
    let mut point = [4; 65];
    point[1..].copy_from_slice(&raw[..64]);
    PublicKey::from_sec1(&point)?;
    let mut prefixed = Vec::new();
    prefixed
        .try_reserve_exact(raw.len() + 1)
        .map_err(|_| Error::InvalidLength)?;
    prefixed.push(4);
    prefixed.extend_from_slice(raw);
    let cipher = Cipher::from_slice(&prefixed, mode.into()).map_err(|_| Error::InvalidPoint)?;
    Ok(cipher.cats_to_static())
}

fn decode_der(der: &[u8]) -> Result<Cipher<'_>> {
    let cipher = Cipher::from_der(der).map_err(|_| Error::InvalidEncoding)?;
    if cipher.c2().is_empty() {
        return Err(Error::InvalidLength);
    }
    Ok(cipher)
}

/// Convert raw ciphertext to a DER SM2Cipher sequence.
pub fn ciphertext_to_der(raw: &[u8], mode: CipherMode) -> Result<Vec<u8>> {
    decode_raw(raw, mode)?
        .to_der()
        .map_err(|_| Error::InvalidEncoding)
}

/// Decode DER into raw ciphertext with a SEC1 uncompressed C1 point.
pub fn ciphertext_from_der(der: &[u8], mode: CipherMode) -> Result<Vec<u8>> {
    decode_der(der)?
        .to_vec(mode.into(), false)
        .map_err(|_| Error::InvalidEncoding)
}

impl PublicKey {
    /// Encrypt a nonempty message using SM2 with SM3 and a fresh ephemeral key.
    pub fn encrypt(&self, plaintext: &[u8], mode: CipherMode) -> Result<Vec<u8>> {
        if plaintext.is_empty() || plaintext.len() > isize::MAX as usize - 97 {
            return Err(Error::InvalidLength);
        }
        let key = EncryptingKey::new_with_mode(self.0, mode.into());
        let mut rng = RandomSource::new();
        key.encrypt(&mut rng, plaintext).map_err(|_| {
            if rng.0 == 0 {
                Error::RandomUnavailable
            } else {
                Error::InvalidInput
            }
        })
    }
}

impl PrivateKey {
    /// Authenticate and decrypt raw or DER ciphertext. Never guesses the raw
    /// component ordering. DER is independent of the selected ordering.
    pub fn decrypt(&self, ciphertext: &[u8], mode: CipherMode) -> Result<Zeroizing<Vec<u8>>> {
        let cipher = if ciphertext.first() == Some(&0x30) {
            // First try DER. A legacy prefixless point may also start with 30.
            decode_der(ciphertext).or_else(|_| decode_raw(ciphertext, mode))?
        } else {
            decode_raw(ciphertext, mode)?
        };
        let key = DecryptingKey::new_with_mode(self.0.to_nonzero_scalar(), mode.into());
        let mut plaintext = Zeroizing::new(vec![0u8; cipher.c2().len()]);
        key.decrypt_cipher_with_buf(&cipher, &mut plaintext)
            .map_err(|_| Error::AuthenticationFailed)?;
        // GM/T 0003.4 B4 also rejects an all-zero KDF mask. In that case C2=M.
        if bool::from(plaintext.as_slice().ct_eq(cipher.c2())) {
            return Err(Error::AuthenticationFailed);
        }
        Ok(plaintext)
    }
}
